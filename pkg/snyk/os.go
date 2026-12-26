package snyk

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

// maxOSRelease bounds the size of an os-release file.
const maxOSRelease = 64 << 10

// OS is a distribution that Snyk supports. Only ReadOS makes one; the zero
// value stands for an unknown OS.
type OS struct {
	id, version string
}

func (o OS) String() string { return o.id + " " + o.version }

// The CLI reads the file with the same rules: the first match counts, and only
// double quotes are removed. A file that a shell reads in another way must not
// pass here under a name that Snyk does not get.
var (
	idLine      = regexp.MustCompile(`(?m)^ID=(.+)$`)
	versionLine = regexp.MustCompile(`(?m)^VERSION_ID=(.+)$`)
)

// ReadOS finds the distribution of an image in its files. rootfs is a tar stream
// of the final file system: the layers are merged and have no whiteouts. It is
// an error if the distribution is not known or not supported by Snyk, because
// Snyk then reports no vulnerabilities whatever the image contains.
func ReadOS(rootfs io.Reader) (OS, error) {
	var etc, usrLib string
	for tr := tar.NewReader(rootfs); ; {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return OS{}, &ScanError{"the files of the image cannot be read", err}
		}
		var target *string
		switch path.Clean("/" + header.Name) {
		case "/etc/os-release":
			target = &etc
		case "/usr/lib/os-release":
			target = &usrLib
		}
		if target == nil || header.Typeflag != tar.TypeReg {
			continue // a link in /etc leads to the file in /usr/lib
		}
		if header.Size > maxOSRelease {
			return OS{}, &ScanError{"the os-release file of the image is too large", nil}
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return OS{}, &ScanError{"the files of the image cannot be read", err}
		}
		*target = string(content)
	}

	content := etc
	if content == "" {
		content = usrLib
	}
	id := value(idLine, content)
	if id == "" {
		return OS{}, &ScanError{"the image does not say which Linux distribution it is, so Snyk cannot find its vulnerabilities", nil}
	}
	version := value(versionLine, content)
	if version == "" {
		version = unstable
	}
	found := OS{id: id, version: version}
	if !supported(id, version) {
		return OS{}, &ScanError{fmt.Sprintf("Snyk does not support the Linux distribution of the image, %.100q", found), nil}
	}
	return found, nil
}

func value(line *regexp.Regexp, content string) string {
	match := line.FindStringSubmatch(content)
	if match == nil {
		return ""
	}
	return strings.ReplaceAll(match[1], `"`, "")
}
