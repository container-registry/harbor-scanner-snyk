package snyk

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"os"
	"slices"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// archiveConfig is the image configuration in the archive. The CLI sends the
// configuration to Snyk, so this one has only what describes the platform and the
// layers: no variables, labels, commands, user, author, dates or history.
type archiveConfig struct {
	Architecture string    `json:"architecture"`
	Variant      string    `json:"variant,omitempty"`
	OS           string    `json:"os"`
	Config       struct{}  `json:"config"`
	RootFS       v1.RootFS `json:"rootfs"`
}

// archiveManifest is the entry for the image in manifest.json.
type archiveManifest struct {
	Config   string
	RepoTags []string
	Layers   []string
}

// writeArchive writes the image to the empty file in the format of `docker save`,
// with unpacked layers. It is an error if a layer or the configuration ends beyond
// maxSize; the end of the tar file does not count.
func writeArchive(file *os.File, image v1.Image, maxSize int64) error {
	source, err := image.ConfigFile()
	if err != nil {
		return err
	}
	layers, err := image.Layers()
	if err != nil {
		return err
	}
	a := &archive{file: file, maxSize: maxSize, layers: map[v1.Hash]string{}}
	config := archiveConfig{
		Architecture: source.Architecture, Variant: source.Variant, OS: source.OS,
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{}},
	}
	manifest := archiveManifest{RepoTags: []string{}, Layers: []string{}}
	for _, layer := range layers {
		diffID, err := a.addLayer(layer)
		if err != nil {
			return err
		}
		config.RootFS.DiffIDs = append(config.RootFS.DiffIDs, v1.Hash{Algorithm: "sha256", Hex: diffID})
		manifest.Layers = append(manifest.Layers, layerName(diffID))
	}

	rawConfig, err := json.Marshal(config)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(rawConfig)
	manifest.Config = hex.EncodeToString(sum[:]) + ".json"
	rawManifest, err := json.Marshal([]archiveManifest{manifest})
	if err != nil {
		return err
	}
	if err := a.add(rawConfig, manifest.Config); err != nil {
		return err
	}
	if err := a.add(rawManifest, "manifest.json"); err != nil {
		return err
	}
	return a.close()
}

func layerName(diffID string) string { return diffID + "/layer.tar" }

// tarBlock is the unit of a tar file. A header has one block.
const tarBlock = 512

// archive writes a tar file. The size and the name of a layer are only known at its
// end, so the header of a file is written after its content.
type archive struct {
	file          *os.File
	size, maxSize int64
	// layers has the hash of each unpacked layer by the digest of the packed one.
	layers map[v1.Hash]string
}

// addLayer adds the unpacked layer, if it is not there yet, and returns the hex form
// of its SHA-256.
func (a *archive) addLayer(layer v1.Layer) (string, error) {
	digest, err := layer.Digest()
	if err != nil {
		return "", err
	}
	if diffID, ok := a.layers[digest]; ok {
		return diffID, nil
	}
	content, err := layer.Uncompressed()
	if err != nil {
		return "", err
	}
	defer content.Close()
	hash := sha256.New()
	size, err := a.write(io.TeeReader(content, hash))
	if err != nil {
		return "", err
	}
	diffID := hex.EncodeToString(hash.Sum(nil))
	known := slices.Contains(slices.Collect(maps.Values(a.layers)), diffID)
	a.layers[digest] = diffID
	if known {
		return diffID, nil // Only the packing differs. The next file overwrites it.
	}
	return diffID, a.finish(layerName(diffID), size)
}

func (a *archive) add(content []byte, name string) error {
	size, err := a.write(bytes.NewReader(content))
	if err != nil {
		return err
	}
	return a.finish(name, size)
}

// write puts the content behind the place for the header.
func (a *archive) write(content io.Reader) (int64, error) {
	start := a.size + tarBlock
	left := max(0, a.maxSize-start)
	size, err := io.Copy(io.NewOffsetWriter(a.file, start), io.LimitReader(content, left+1))
	if err == nil && size > left {
		err = &ScanError{Reason: "the image is larger than the adapter allows"}
	}
	return size, err
}

// finish writes the header of the content that write has written.
func (a *archive) finish(name string, size int64) error {
	var header bytes.Buffer
	// The GNU format has one block also for a file of more than 8 GiB.
	err := tar.NewWriter(&header).WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, Format: tar.FormatGNU})
	if err != nil {
		return err
	}
	if _, err := a.file.WriteAt(header.Bytes(), a.size); err != nil {
		return err
	}
	a.size += tarBlock + (size+tarBlock-1)/tarBlock*tarBlock
	return nil
}

// close ends the file with two blocks of zeros.
func (a *archive) close() error {
	if err := a.file.Truncate(a.size); err != nil {
		return err
	}
	return a.file.Truncate(a.size + 2*tarBlock)
}
