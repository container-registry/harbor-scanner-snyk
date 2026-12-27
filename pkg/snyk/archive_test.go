package snyk

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/google/go-containerregistry/pkg/v1/validate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const maxSize = 1 << 20

// testLayer returns a gzip layer with the given names and contents.
func testLayer(t *testing.T, namesAndContents ...string) v1.Layer {
	t.Helper()
	return layerOf(t, tarFile(t, namesAndContents...))
}

func layerOf(t *testing.T, content []byte) v1.Layer {
	t.Helper()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(content)), nil },
		tarball.WithMediaType(types.OCILayer))
	require.NoError(t, err)
	return layer
}

func tarFile(t *testing.T, namesAndContents ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(namesAndContents); i += 2 {
		content := namesAndContents[i+1]
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: namesAndContents[i], Mode: 0o644, Size: int64(len(content))}))
		_, err := io.WriteString(tw, content)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func testImage(t *testing.T, layers ...v1.Layer) v1.Image {
	t.Helper()
	image, err := mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1), layers...)
	require.NoError(t, err)
	return image
}

func archiveFile(t *testing.T) *os.File {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "image.tar"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func TestWriteArchive(t *testing.T) {
	first, second := testLayer(t, "etc/os-release", "ID=alpine\n"), testLayer(t, "a", strings.Repeat("a", 5000))
	image, err := mutate.ConfigFile(testImage(t, first, second, first, second), &v1.ConfigFile{
		Architecture: "arm64", Variant: "v8", OS: "linux", Author: "marker", Container: "marker", DockerVersion: "marker",
		Config: v1.Config{
			Env: []string{"MARKER=marker"}, Labels: map[string]string{"marker": "marker"}, User: "marker",
			Entrypoint: []string{"/marker"}, Cmd: []string{"marker"}, WorkingDir: "/marker", Volumes: map[string]struct{}{"/marker": {}},
		},
		History: []v1.History{{CreatedBy: "RUN marker"}},
		RootFS:  v1.RootFS{Type: "layers", DiffIDs: diffIDs(t, first, second, first, second)},
	})
	require.NoError(t, err)
	file := archiveFile(t)
	require.NoError(t, writeArchive(file, image, maxSize))

	content, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	assert.NotContains(t, string(content), "marker")
	files := map[string]string{}
	var names []string
	for tr := tar.NewReader(bytes.NewReader(content)); ; {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		files[header.Name] = string(body)
		names = append(names, header.Name)
	}
	require.Len(t, names, 4, "each layer once, the configuration and the manifest")
	ids := diffIDs(t, first, second)
	assert.Equal(t, []string{ids[0].Hex + "/layer.tar", ids[1].Hex + "/layer.tar", names[2], "manifest.json"}, names)
	assert.Regexp(t, `^[0-9a-f]{64}\.json$`, names[2])
	assert.JSONEq(t, `[{"Config":"`+names[2]+`","RepoTags":[],"Layers":["`+
		strings.Join([]string{names[0], names[1], names[0], names[1]}, `","`)+`"]}]`, files["manifest.json"])
	rawIDs, err := json.Marshal(diffIDs(t, first, second, first, second))
	require.NoError(t, err)
	assert.JSONEq(t, `{"architecture":"arm64","variant":"v8","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":`+
		string(rawIDs)+`}}`, files[names[2]])

	archived, err := tarball.ImageFromPath(file.Name(), nil)
	require.NoError(t, err)
	require.NoError(t, validate.Image(archived))
}

func diffIDs(t *testing.T, layers ...v1.Layer) []v1.Hash {
	t.Helper()
	var ids []v1.Hash
	for _, layer := range layers {
		id, err := layer.DiffID()
		require.NoError(t, err)
		ids = append(ids, id)
	}
	return ids
}

func TestWriteArchiveLimit(t *testing.T) {
	image := testImage(t, testLayer(t, "a", strings.Repeat("a", 5000)))
	file := archiveFile(t)
	require.NoError(t, writeArchive(file, image, maxSize))
	info, err := file.Stat()
	require.NoError(t, err)

	require.NoError(t, writeArchive(archiveFile(t), image, info.Size()))
	for _, limit := range []int64{1, 512, 5000, info.Size() - 2048} {
		file := archiveFile(t)
		err := writeArchive(file, image, limit)
		var scanErr *ScanError
		require.ErrorAs(t, err, &scanErr, "%d bytes", limit)
		assert.Equal(t, "the image is larger than the adapter allows", scanErr.Reason)
		info, err := file.Stat()
		require.NoError(t, err)
		assert.LessOrEqual(t, info.Size(), limit+tarBlock+1)
	}
}

// A size of 8 GiB does not fit in the number format of the first tar files.
func TestArchiveHeaderOfLargeFile(t *testing.T) {
	file := archiveFile(t)
	a := &archive{file: file}
	require.NoError(t, a.finish("large", 9<<30))
	assert.Equal(t, int64(9<<30+tarBlock), a.size)
	header, err := tar.NewReader(file).Next()
	require.NoError(t, err)
	assert.Equal(t, int64(9<<30), header.Size)
}
