package fakesnyk

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRealCLI runs the Snyk CLI named in SNYK_TEST_CLI against the fake server
// and checks what it sends for an image with and without its private config.
// It is off by default, and refuses to run where the CLI could reach a network:
//
//	go test -c -o fakesnyk.test ./test/fake-snyk-server
//	SNYK_TEST_CLI=/path/to/snyk unshare -r -n -m sh -c \
//	  'ip link set lo up && mount -t tmpfs none /run && ./fakesnyk.test -test.v -test.run TestRealCLI'
//
// With SNYK_TEST_RECORD set to a directory, requests and CLI output go there.
func TestRealCLI(t *testing.T) {
	cli := os.Getenv("SNYK_TEST_CLI")
	if cli == "" {
		t.Skip("SNYK_TEST_CLI is not set")
	}
	requireClosedNetwork(t)

	config := func() map[string]any {
		return map[string]any{
			"Env":        []string{"PATH=/bin", "MARKER_ENV=marker-env-value"},
			"Labels":     map[string]string{"marker.label": "marker-label-value"},
			"Entrypoint": []string{"/marker-entrypoint"},
			"Cmd":        []string{"marker-cmd"},
			"WorkingDir": "/marker-workdir",
			"User":       "marker-user",
			"Volumes":    map[string]any{"/marker-volume": map[string]any{}},
		}
	}
	history := []map[string]any{{"created": "2024-01-01T00:00:00Z", "created_by": "RUN echo marker-history"}}
	private := []string{"MARKER_ENV", "marker-env-value", "marker.label", "marker-label-value", "marker-history"}
	others := []string{
		"marker-entrypoint", "marker-cmd", "marker-workdir", "marker-user", "marker-volume", "marker-author",
		"marker-registry.example", "marker-repo", "marker-tag", "marker-dir", "marker-archive", "marker-file-name",
		"marker-file-content", "marker-app", Token,
	}
	if host, err := os.Hostname(); err == nil {
		others = append(others, host)
	}

	original := image{config: config(), history: history, author: "marker-author", tag: "marker-registry.example/marker-repo:marker-tag"}
	byHand := original
	byHand.config, byHand.history = config(), nil
	delete(byHand.config, "Env")
	delete(byHand.config, "Labels")
	bare := image{}

	for _, tc := range []struct {
		name  string
		image image
		clean bool
	}{{"original", original, false}, {"without env labels history", byHand, true}, {"empty config and no name", bare, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(t, Findings)
			dir := filepath.Join(t.TempDir(), "marker-dir")
			require.NoError(t, os.Mkdir(dir, 0o755))
			archive := filepath.Join(dir, "marker-archive.tar")
			require.NoError(t, os.WriteFile(archive, tc.image.archive(t), 0o600))
			out, code := runCLI(t, cli, s.URL, archive)
			require.Equal(t, 1, code, "%s", out)
			require.True(t, json.Valid(out), "%s", out)

			requests := s.Requests()
			for _, r := range requests {
				sent := slices.DeleteFunc(slices.Concat(private, others), func(m string) bool { return !r.Contains(m) })
				t.Logf("%s %s, %d bytes, has %q", r.Method, r.Path, len(r.Body), sent)
			}
			keep(t, out, requests)
			AssertNothingPrivate(t, requests, "marker-registry.example", "marker-repo")
			if tc.clean {
				AssertNothingPrivate(t, requests, private...)
				return
			}
			for _, m := range private { // the check above must be able to see them
				require.True(t, slices.ContainsFunc(requests, func(r Request) bool { return r.Contains(m) }), m)
			}
		})
	}

	for _, mode := range []Mode{Clean, Unauthorized, Forbidden, RateLimit, TestLimit, ServerError, BrokenJSON} {
		t.Run(string(mode), func(t *testing.T) {
			s := New(t, mode)
			archive := filepath.Join(t.TempDir(), "image.tar")
			require.NoError(t, os.WriteFile(archive, bare.archive(t), 0o600))
			out, code := runCLI(t, cli, s.URL, archive)
			tests := slices.DeleteFunc(s.Requests(), func(r Request) bool { return !strings.Contains(r.Path, testPath) })
			t.Logf("exit %d, %d test requests, valid JSON %t", code, len(tests), json.Valid(out))
			keep(t, out, s.Requests())
			require.NotEmpty(t, tests, "the CLI did not ask for a test")
			if mode == Clean {
				require.Equal(t, 0, code)
			} else {
				require.Equal(t, 2, code)
			}
		})
	}
}

func requireClosedNetwork(t *testing.T) {
	t.Helper()
	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, i := range ifaces {
		require.NotZero(t, i.Flags&net.FlagLoopback, "interface %s: run this in a network namespace with loopback only", i.Name)
	}
	// Name lookups can leave the namespace through this socket.
	require.NoDirExists(t, "/run/systemd/resolve", "hide /run from the CLI")
}

func runCLI(t *testing.T, cli, url, archive string) ([]byte, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "container", "test", "--json", "docker-archive:"+archive)
	home := t.TempDir()
	cmd.Dir = home
	cmd.Env = []string{
		"HOME=" + home, "TMPDIR=" + home, "PATH=/nonexistent", "DOCKER_CONFIG=" + home,
		"SNYK_API=" + url, "SNYK_TOKEN=" + Token, "SNYK_DISABLE_ANALYTICS=1",
		"SNYK_HTTP_PROTOCOL_UPGRADE=0", // else the CLI turns http://127.0.0.1 into https
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if stderr.Len() > 0 {
		t.Logf("stderr: %.2000s", stderr.String())
	}
	return stdout.Bytes(), cmd.ProcessState.ExitCode()
}

func keep(t *testing.T, out []byte, requests []Request) {
	t.Helper()
	root := os.Getenv("SNYK_TEST_RECORD")
	if root == "" {
		return
	}
	dir := filepath.Join(root, filepath.Base(t.Name()))
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "stdout.json"), out, 0o600))
	for i, r := range requests {
		text := fmt.Sprintf("%s %s\n%v\n\n%s\n", r.Method, r.Path, r.Header, r.Body)
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d.txt", i)), []byte(text), 0o600))
	}
}

// image is a made-up Alpine image with one OS package and one npm app.
type image struct {
	config      map[string]any
	history     []map[string]any
	author, tag string
}

func (i image) archive(t *testing.T) []byte {
	t.Helper()
	layer := tarball(t,
		"etc/os-release", "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.19.1\n",
		"lib/apk/db/installed", "P:busybox\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n",
		"marker-file-name", "marker-file-content",
		"app/package.json", `{"name":"marker-app","version":"1.0.0","dependencies":{"ms":"2.0.0"}}`,
		"app/package-lock.json", `{"name":"marker-app","version":"1.0.0","lockfileVersion":2,"requires":true,"packages":{`+
			`"":{"name":"marker-app","version":"1.0.0","dependencies":{"ms":"2.0.0"}},"node_modules/ms":{"version":"2.0.0"}},`+
			`"dependencies":{"ms":{"version":"2.0.0"}}}`,
	)
	config := map[string]any{
		"architecture": "amd64", "os": "linux", "config": i.config,
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + sum(layer)}},
	}
	if i.history != nil {
		config["history"] = i.history
	}
	if i.author != "" {
		config["author"] = i.author
	}
	rawConfig, err := json.Marshal(config)
	require.NoError(t, err)
	tags := []string{}
	if i.tag != "" {
		tags = append(tags, i.tag)
	}
	manifest, err := json.Marshal([]map[string]any{{
		"Config": sum(rawConfig) + ".json", "RepoTags": tags, "Layers": []string{sum(layer) + "/layer.tar"},
	}})
	require.NoError(t, err)
	return tarball(t, sum(rawConfig)+".json", string(rawConfig), sum(layer)+"/layer.tar", string(layer), "manifest.json", string(manifest))
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func tarball(t *testing.T, namesAndContents ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(namesAndContents); i += 2 {
		name, content := namesAndContents[i], namesAndContents[i+1]
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}
