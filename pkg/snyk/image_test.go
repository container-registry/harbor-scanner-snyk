package snyk

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

const (
	robot    = "robot$marker"
	password = "marker-password"
	token    = "marker-token"
)

var basic = "Basic " + base64.StdEncoding.EncodeToString([]byte(robot+":"+password))

// serve starts a registry on the loopback interface that has the artifact, and
// returns the scan request for it. Like Harbor, it gives a token for the credentials
// of the request. override answers a request if it returns true.
func serve(t *testing.T, artifact remote.Taggable, override func(http.ResponseWriter, *http.Request) bool) harbor.ScanRequest {
	t.Helper()
	noLogins := t.TempDir()
	t.Setenv("DOCKER_CONFIG", noLogins)
	t.Setenv("REGISTRY_AUTH_FILE", filepath.Join(noLogins, "auth.json"))
	t.Setenv("TMPDIR", t.TempDir())

	content := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	upload := httptest.NewServer(content)
	defer upload.Close()
	target, err := name.NewTag(strings.TrimPrefix(upload.URL, "http://")+"/marker-project/marker-repo:marker-tag", name.Insecure)
	require.NoError(t, err)
	switch artifact := artifact.(type) {
	case v1.ImageIndex:
		require.NoError(t, remote.WriteIndex(target, artifact))
	case v1.Image:
		require.NoError(t, remote.Write(target, artifact))
	default:
		require.NoError(t, remote.Put(target, artifact))
	}
	stored, err := remote.Get(target)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if override != nil && override(w, r) {
			return
		}
		switch authorization := r.Header.Get("Authorization"); {
		case r.URL.Path == "/service/token" && authorization == basic:
			_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
			return
		case authorization != "Bearer "+token:
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://`+r.Host+`/service/token",service="harbor-registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		content.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return harbor.ScanRequest{
		Registry: harbor.Registry{URL: server.URL, Authorization: basic},
		Artifact: harbor.Artifact{Repository: "marker-project/marker-repo", Digest: stored.Digest.String()},
	}
}

// requireNothingLeft checks that a scan has deleted all its files.
func requireNothingLeft(t *testing.T) {
	t.Helper()
	left, err := os.ReadDir(os.TempDir())
	require.NoError(t, err)
	require.Empty(t, left)
}

func TestPullImage(t *testing.T) {
	image, err := mutate.Config(testImage(t,
		testLayer(t, "etc/os-release", "ID=alpine\nVERSION_ID=3.18.0\n"),
		testLayer(t, "etc/.wh.os-release", "", "usr/lib/os-release", "ID=alpine\nVERSION_ID=3.19.1\n"),
	), v1.Config{Env: []string{"MARKER=marker"}})
	require.NoError(t, err)
	pulled, err := PullImage(t.Context(), serve(t, image, nil), maxSize)
	require.NoError(t, err)
	assert.Equal(t, OS{id: "alpine", version: "3.19.1"}, pulled.OS)
	assert.Equal(t, "image/image.tar", path.Join(filepath.Base(filepath.Dir(pulled.Archive)), filepath.Base(pulled.Archive)))
	content, err := os.ReadFile(pulled.Archive)
	require.NoError(t, err)
	assert.NotContains(t, string(content), "marker", "the name or the configuration of the image")
	pulled.Remove()
	requireNothingLeft(t)
}

func TestPullImageErrors(t *testing.T) {
	alpine := testImage(t, testLayer(t, "etc/os-release", "ID=alpine\nVERSION_ID=3.19.1\n"))
	// answer lets the registry send the status and an error that quotes the request.
	answer := func(status int, part string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.Contains(r.URL.Path, part) || r.Header.Get("Authorization") == "" {
				return false
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, r.Header.Get("Authorization")+" "+robot+" "+password+" https://storage/x?sig=marker-signature")
			return true
		}
	}
	const (
		unreadable = "the image could not be read from the registry"
		noImage    = "the artifact is not a container image, or it has content of a type that is not supported"
	)
	for name, tc := range map[string]struct {
		artifact  remote.Taggable // alpine by default
		override  func(http.ResponseWriter, *http.Request) bool
		change    func(*harbor.ScanRequest)
		maxSize   int64
		reason    string
		temporary bool
	}{
		"wrong password": {
			change: func(r *harbor.ScanRequest) { r.Registry.Authorization = "Basic eDp5" },
			reason: "the registry refused the credentials of the scan",
		},
		"no access": {override: answer(http.StatusForbidden, "/manifests/"), reason: "the registry refused the credentials of the scan"},
		"unknown digest": {
			change: func(r *harbor.ScanRequest) { r.Artifact.Digest = "sha256:" + strings.Repeat("0", 64) },
			reason: "the image does not exist in the registry",
		},
		"missing layer":  {override: answer(http.StatusNotFound, "/blobs/"), reason: "the image does not exist in the registry"},
		"registry fails": {override: answer(http.StatusInternalServerError, "/manifests/"), reason: unreadable, temporary: true},
		"wrong content":  {override: answer(http.StatusOK, "/blobs/"), reason: unreadable, temporary: true},
		"no registry": {
			change: func(r *harbor.ScanRequest) { r.Registry.URL = "http://127.0.0.1:1" },
			reason: unreadable, temporary: true,
		},
		"index": {artifact: mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: alpine}), reason: noImage},
		"chart": {artifact: mutate.ConfigMediaType(alpine, "application/vnd.cncf.helm.config.v1+json"), reason: noImage},
		"signature": {
			artifact: testImage(t, static.NewLayer([]byte("{}"), "application/vnd.dev.cosign.simplesigning.v1+json")),
			reason:   noImage,
		},
		"too large":                {maxSize: 1500, reason: "the image is larger than the adapter allows"},
		"unsupported distribution": {artifact: testImage(t, testLayer(t, "etc/os-release", "ID=marker\n")), reason: `Snyk does not support the Linux distribution of the image, "marker unstable"`},
		"hard links of ostree": {
			artifact: testImage(t, layerOf(t, rootfs(t, ostreeFiles("ID=centos\nVERSION_ID=9\n")...))),
			reason:   "the adapter does not support the layout of the image: its operating system files are hard links, as in images based on ostree",
		},
		"layer is no tar file": {
			artifact: testImage(t, static.NewLayer(bytes.Repeat([]byte("x"), 600), types.OCIUncompressedLayer),
				testLayer(t, "etc/os-release", "ID=alpine\nVERSION_ID=3.19.1\n")),
			reason: "the files of the image cannot be read",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.artifact == nil {
				tc.artifact = alpine
			}
			request := serve(t, tc.artifact, tc.override)
			if tc.change != nil {
				tc.change(&request)
			}
			if tc.maxSize == 0 {
				tc.maxSize = maxSize
			}
			image, err := PullImage(t.Context(), request, tc.maxSize)
			assert.Nil(t, image)
			assertScanError(t, err, tc.reason, tc.temporary)
			for _, secret := range []string{robot, password, token, strings.TrimPrefix(basic, "Basic "), "marker-signature"} {
				assert.NotContains(t, err.Error(), secret)
			}
			requireNothingLeft(t)
		})
	}
}

// ociManifest is an artifact of which the registry has only the manifest.
type ociManifest string

func (m ociManifest) RawManifest() ([]byte, error)      { return []byte(m), nil }
func (ociManifest) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }

// The configuration is kept in memory, so its size is checked before it is read.
func TestPullImageLimitsConfiguration(t *testing.T) {
	for _, size := range []string{"-1", "8388609", "1000000000000"} {
		t.Run(size, func(t *testing.T) {
			blobs := 0
			request := serve(t, ociManifest(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:`+
				strings.Repeat("0", 64)+`","size":`+size+`},"layers":[]}`), func(_ http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/blobs/") {
					blobs++
				}
				return false
			})
			_, err := PullImage(t.Context(), request, maxSize)
			assertScanError(t, err, "the configuration of the image is too large", false)
			assert.Zero(t, blobs)
		})
	}
}

func assertScanError(t *testing.T, err error, reason string, temporary bool) {
	t.Helper()
	var scanErr *ScanError
	require.ErrorAs(t, err, &scanErr)
	assert.Equal(t, reason, scanErr.Reason)
	assert.Equal(t, temporary, scanErr.Retryable())
}

// The author of an image chooses the URLs of its layers.
func TestPullImageDoesNotCallURLsOfLayers(t *testing.T) {
	called := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer other.Close()
	image, err := mutate.Append(testImage(t), mutate.Addendum{Layer: testLayer(t, "a", "b"), URLs: []string{other.URL}})
	require.NoError(t, err)
	_, err = PullImage(t.Context(), serve(t, image, nil), maxSize)
	assertScanError(t, err, "the artifact is not a container image, or it has content of a type that is not supported", false)
	assert.False(t, called)
}

func TestPullImageKeepsToHTTPS(t *testing.T) {
	requests := 0
	request := serve(t, testImage(t), func(http.ResponseWriter, *http.Request) bool { requests++; return false })
	request.Registry.URL = strings.Replace(request.Registry.URL, "http://", "https://", 1)
	_, err := PullImage(t.Context(), request, maxSize)
	assertScanError(t, err, "the image could not be read from the registry", true)
	assert.Zero(t, requests, "a request without TLS")

	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	request.Registry.URL = server.URL
	_, err = PullImage(t.Context(), request, maxSize)
	assertScanError(t, err, "the TLS certificate of the registry cannot be verified", false)
}

func TestPullImageStops(t *testing.T) {
	waiting := make(chan struct{}, 10)
	request := serve(t, testImage(t, testLayer(t, "a", "b")), func(_ http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/blobs/") {
			return false
		}
		waiting <- struct{}{}
		<-r.Context().Done()
		return true
	})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, err := PullImage(ctx, request, maxSize)
	assertScanError(t, err, "the registry did not deliver the image within the time limit of the scan", true)
	requireNothingLeft(t)

	<-waiting
	ctx, cancel = context.WithCancel(t.Context())
	go func() { <-waiting; cancel() }()
	_, err = PullImage(ctx, request, maxSize)
	assert.Equal(t, context.Canceled, err)
	requireNothingLeft(t)
}
