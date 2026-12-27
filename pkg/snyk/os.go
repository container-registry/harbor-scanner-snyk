package snyk

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
)

// maxOSRelease bounds the size of an os-release file.
const maxOSRelease = 64 << 10

// OS is a distribution that Snyk supports, or noDistribution. Only ReadOS makes
// one; the zero value stands for an unknown OS.
type OS struct {
	id, version string
}

func (o OS) String() string { return o.id + " " + o.version }

// noDistribution is the OS of an image without OS data, such as one that has only
// a Go binary. Snyk can still find applications in it.
var noDistribution = OS{id: "no", version: "distribution"}

// The CLI reads the file with the same rules: the first match counts, and only
// double quotes are removed. A file that a shell reads in another way must not
// pass here under a name that Snyk does not get.
var (
	idLine      = regexp.MustCompile(`(?m)^ID=(.+)$`)
	versionLine = regexp.MustCompile(`(?m)^VERSION_ID=(.+)$`)
)

// osData matches the files in which the CLI looks for the distribution or its
// packages, and the directories of the package databases.
var osData = regexp.MustCompile(`^/(etc/(os-release|lsb-release|debian_version|(alpine|redhat|oracle|centos)-release)|` +
	`usr/lib/os-release|(usr/)?lib/apk/db(/.*)?|var/lib/(dpkg|rpm|chisel)(/.*)?|usr/lib/sysimage/rpm(/.*)?)$`)

// ReadOS finds the distribution of an image in its files. rootfs is a tar stream
// of the final file system: the layers are merged and have no whiteouts. An image
// without any OS data has noDistribution. In other cases it is an error if the
// distribution is not known or not supported by Snyk, because Snyk then reports
// no vulnerabilities whatever packages the image contains.
func ReadOS(rootfs io.Reader) (OS, error) {
	var etc, usrLib string
	hasOSData, hardLink := false, false
	for tr := tar.NewReader(rootfs); ; {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return OS{}, &ScanError{Reason: "the files of the image cannot be read", Err: err}
		}
		if slices.Contains(strings.Split(header.Name, "/"), "..") {
			return OS{}, &ScanError{Reason: "the image has a file name with a parent directory in it"}
		}
		name := path.Clean("/" + header.Name)
		hasOSData = hasOSData || osData.MatchString(name)
		var target *string
		switch name {
		case "/etc/os-release":
			target = &etc
		case "/usr/lib/os-release":
			target = &usrLib
		}
		hardLink = hardLink || target != nil && header.Typeflag == tar.TypeLink
		if target == nil || header.Typeflag != tar.TypeReg {
			continue // a link in /etc leads to the file in /usr/lib
		}
		if header.Size > maxOSRelease {
			return OS{}, &ScanError{Reason: "the os-release file of the image is too large"}
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			return OS{}, &ScanError{Reason: "the files of the image cannot be read", Err: err}
		}
		*target = string(content)
	}

	if !hasOSData {
		return noDistribution, nil
	}
	content := etc
	if content == "" {
		content = usrLib
	}
	if content == "" && hardLink {
		return OS{}, &ScanError{Reason: "the adapter does not support the layout of the image: " +
			"its operating system files are hard links, as in images based on ostree"}
	}
	id := value(idLine, content)
	if id == "" {
		return OS{}, &ScanError{Reason: "the image does not say which Linux distribution it is, so Snyk cannot find its vulnerabilities"}
	}
	version := value(versionLine, content)
	if version == "" {
		version = unstable
	}
	found := OS{id: id, version: version}
	if !supported(id, version) {
		return OS{}, &ScanError{Reason: fmt.Sprintf("Snyk does not support the Linux distribution of the image, %.100q", found)}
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
