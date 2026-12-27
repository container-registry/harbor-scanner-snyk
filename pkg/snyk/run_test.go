//go:build unix

package snyk

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	fakesnyk "github.com/container-registry/harbor-scanner-snyk/test/fake-snyk-server"
)

// fakeCLI returns a configuration with the fake CLI in the given mode, and the
// directory with its files "args" and "env".
func fakeCLI(t *testing.T, mode string) (etc.Snyk, string) {
	t.Helper()
	dir := t.TempDir()
	cli, err := fakesnyk.CLI(dir, mode)
	require.NoError(t, err)
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(fakesnyk.Token+"\n"), 0o600))
	return etc.Snyk{
		Timeout: time.Minute, MaxImageSize: maxSize, CLI: cli, TokenFile: tokenFile,
		APIURL: fakesnyk.New(t, fakesnyk.Clean).URL,
	}, dir
}

func scanAlpine(t *testing.T, ctx context.Context, config etc.Snyk) (harbor.ScanReport, error) {
	t.Helper()
	request := serve(t, testImage(t, testLayer(t, "etc/os-release", "ID=alpine\nVERSION_ID=3.19.1\n")), nil)
	report, err := Scan(ctx, config, request, harbor.Scanner{Name: "Snyk"})
	if err == nil {
		assert.Equal(t, request.Artifact, report.Artifact)
	}
	requireNothingLeft(t)
	return report, err
}

// captureLog returns what the test logs.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &out
}

func TestScan(t *testing.T) {
	for mode, want := range map[string]struct {
		severity harbor.Severity
		items    int
	}{fakesnyk.CLIClean: {harbor.SevNone, 0}, fakesnyk.CLIFindings: {harbor.SevMedium, 1}} {
		t.Run(mode, func(t *testing.T) {
			config, _ := fakeCLI(t, mode)
			report, err := scanAlpine(t, t.Context(), config)
			require.NoError(t, err)
			assert.Equal(t, want.severity, report.Severity)
			assert.Len(t, report.Vulnerabilities, want.items)
			assert.WithinDuration(t, time.Now(), report.GeneratedAt, time.Minute)
		})
	}
}

func TestScanCallsCLI(t *testing.T) {
	t.Setenv("ADAPTER_SECRET", "marker")
	t.Setenv("HTTPS_PROXY", "http://proxy.test")
	config, dir := fakeCLI(t, fakesnyk.CLIClean)
	_, err := scanAlpine(t, t.Context(), config)
	require.NoError(t, err)

	args, err := os.ReadFile(filepath.Join(dir, "args"))
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	require.Len(t, lines, 4)
	assert.Equal(t, []string{"container", "test", "--json"}, lines[:3])
	assert.Regexp(t, `^docker-archive:/.*/image/image\.tar$`, lines[3])

	content, err := os.ReadFile(filepath.Join(dir, "env"))
	require.NoError(t, err)
	env := strings.Split(strings.TrimSpace(string(content)), "\n")
	for _, want := range []string{
		"SNYK_TOKEN=" + fakesnyk.Token, "SNYK_API=" + config.APIURL, "SNYK_HTTP_PROTOCOL_UPGRADE=0",
		"SNYK_DISABLE_ANALYTICS=1", "HTTPS_PROXY=http://proxy.test",
	} {
		assert.Contains(t, env, want)
	}
	for _, unwanted := range []string{"marker", robot, password, "\nPATH="} {
		assert.NotContains(t, string(content), unwanted)
	}
}

func TestScanErrors(t *testing.T) {
	for mode, want := range map[string]struct {
		reason    string
		temporary bool
	}{
		fakesnyk.CLIError:        {"the Snyk CLI failed, see the adapter log", false},
		fakesnyk.CLIResultError:  {"the Snyk CLI failed, see the adapter log", false},
		fakesnyk.CLIUnsupported:  {"Snyk found nothing in the image that it can test", false},
		fakesnyk.CLICutOff:       {"the Snyk CLI did not return a complete result", false},
		fakesnyk.CLINoFindings:   {"the Snyk CLI did not return a complete result", false},
		fakesnyk.CLIHuge:         {"the result of the Snyk CLI is too large", false},
		fakesnyk.CLIRefused:      {"Snyk refused the token of the adapter", false},
		fakesnyk.CLILimit:        {"Snyk refused the test, the test limit of the Snyk plan may be used up", false},
		fakesnyk.CLIServerError:  {"Snyk could not run the test because of an error on its side", false},
		fakesnyk.CLINoAnswer:     {"the adapter got no answer from Snyk", false},
		fakesnyk.CLINoConnection: {"Snyk cannot be reached from the adapter", true},
		fakesnyk.CLITimeout:      {"the Snyk CLI ended the test because of its own time limit", false},
		fakesnyk.CLIKilled:       {"the Snyk CLI was killed, most likely because it ran out of memory", false},
	} {
		t.Run(mode, func(t *testing.T) {
			logged := captureLog(t)
			config, _ := fakeCLI(t, mode)
			report, err := scanAlpine(t, t.Context(), config)
			assert.Zero(t, report)
			assertScanError(t, err, want.reason, want.temporary)
			assert.NotContains(t, err.Error()+logged.String(), fakesnyk.Token)
			if mode == fakesnyk.CLIError {
				assert.Contains(t, logged.String(), "made-up diagnostics with [redacted]")
				assert.Contains(t, err.Error(), "made-up error")
			}
		})
	}
}

func TestScanWithoutTokenOrCLI(t *testing.T) {
	const noToken = "the adapter has no usable Snyk token, see the adapter log"
	for name, tc := range map[string]struct {
		change func(*etc.Snyk)
		reason string
	}{
		"no token file":      {func(c *etc.Snyk) { c.TokenFile = "" }, noToken},
		"missing token file": {func(c *etc.Snyk) { c.TokenFile = "/nonexistent/marker" }, noToken},
		"no CLI in PATH":     {func(c *etc.Snyk) { c.CLI = "no-such-cli" }, "the adapter has no Snyk CLI, see the adapter log"},
		"missing CLI":        {func(c *etc.Snyk) { c.CLI = "/nonexistent/snyk" }, "the adapter has no Snyk CLI, see the adapter log"},
		"CLI is a directory": {func(c *etc.Snyk) { c.CLI = os.TempDir() }, "the Snyk CLI could not be run, see the adapter log"},
	} {
		t.Run(name, func(t *testing.T) {
			config, _ := fakeCLI(t, fakesnyk.CLIClean)
			tc.change(&config)
			_, err := scanAlpine(t, t.Context(), config)
			assertScanError(t, err, tc.reason, false)
			assert.NotContains(t, err.Error(), "marker")
		})
	}
}

// timeLimit makes the end of a context look like its deadline, so that a test can choose
// the moment. It has no values, or a derived context would take the original error.
type timeLimit struct{ context.Context }

func (timeLimit) Value(any) any { return nil }

func (l timeLimit) Err() error {
	if l.Context.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

// The end of a scan must also stop what the CLI has started.
func TestScanStops(t *testing.T) {
	for name, tc := range map[string]struct {
		end   func(context.Context) context.Context
		check func(*testing.T, error)
	}{
		"time limit": {
			func(ctx context.Context) context.Context { return timeLimit{ctx} },
			func(t *testing.T, err error) {
				assertScanError(t, err, "the Snyk CLI did not finish within the time limit of the scan", false)
			},
		},
		"canceled": {
			func(ctx context.Context) context.Context { return ctx },
			func(t *testing.T, err error) { assert.Equal(t, context.Canceled, err) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			config, dir := fakeCLI(t, fakesnyk.CLIHangChild)
			started := filepath.Join(dir, "child")
			ctx, cancel := context.WithCancel(t.Context())
			go func() {
				for ctx.Err() == nil {
					if content, _ := os.ReadFile(started); len(content) > 0 {
						cancel()
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
			_, err := scanAlpine(t, tc.end(ctx), config)
			tc.check(t, err)

			content, err := os.ReadFile(started)
			require.NoError(t, err)
			pid, err := strconv.Atoi(strings.TrimSpace(string(content)))
			require.NoError(t, err)
			require.Eventually(t, func() bool { return syscall.Kill(pid, 0) != nil }, 10*time.Second, 10*time.Millisecond)
		})
	}
}

func TestScanTimeout(t *testing.T) {
	config, dir := fakeCLI(t, fakesnyk.CLIClean)
	config.Timeout = time.Nanosecond
	_, err := scanAlpine(t, t.Context(), config)
	assertScanError(t, err, "the registry did not deliver the image within the time limit of the scan", true)
	assert.NoFileExists(t, filepath.Join(dir, "args"), "the CLI ran")
}
