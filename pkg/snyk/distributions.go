package snyk

import (
	"regexp"
	"slices"
	"strings"
)

// unstable is the version of an image whose os-release has no VERSION_ID. The
// CLI uses the same word.
const unstable = "unstable"

// distributions are the ones that Snyk Container supports, by the ID of their
// os-release, with the versions. nil means any version. The list is from
// https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-container/how-snyk-container-works/operating-system-distributions-supported-by-snyk-container
// as of 2026-12-26.
//
// Two entries of the page are not here, so these images are refused: Minimus,
// whose ID is not confirmed, and Chisel images without an os-release. A Chisel
// image with one is an Ubuntu image.
var distributions = map[string][]string{
	"almalinux": {"10", "9", "8"},
	"alpine": {
		"3.25", "3.24", "3.23", "3.22", "3.21", "3.20", "3.19", "3.18", "3.17", "3.16", "3.15", "3.14",
		"3.13", "3.12", "3.11", "3.10", "3.9", "3.8", "3.7", "3.6", "3.5", "3.4", "3.3", "3.2",
	},
	"amzn":       {"2023", "2022", "2", "2018.03"},
	"centos":     {"10", "9", "8", "7", "6"}, // CentOS Linux and CentOS Stream
	"chainguard": nil,
	"debian":     {unstable, "14", "13", "12", "11", "10", "9", "8"},
	"ol":         {"10", "9", "8", "7", "6", "5"},
	"rhel":       {"10", "9", "8", "7", "6"},
	"rocky":      {"10", "9", "8"},
	"sles":       {"15.7", "15.6", "15.5", "15.4", "15.3", "15.2", "15.1", "15.0"},
	"ubuntu": {
		"26.10", "26.04", "25.10", "25.04", "24.10", "24.04", "23.10", "23.04", "22.10", "22.04", "21.10", "21.04",
		"20.10", "20.04", "19.10", "19.04", "18.10", "18.04", "17.10", "17.04", "16.10", "16.04", "15.10", "15.04",
		"14.10", "13.10", "13.04", "12.10",
	},
	"wolfi": nil,
}

// minor matches what can follow a version of the list, such as .1 or nothing.
var minor = regexp.MustCompile(`^(\.[0-9]+)*$`)

// supported reports whether the version is one of the list or a minor version
// of it, such as 3.19.1 of 3.19. A pre-release is not.
func supported(id, version string) bool {
	versions, ok := distributions[id]
	if !ok || versions == nil {
		return ok
	}
	if id == "sles" && version == "15" { // the first release has no minor version
		version = "15.0"
	}
	return slices.ContainsFunc(versions, func(v string) bool {
		rest, ok := strings.CutPrefix(version, v)
		return ok && minor.MatchString(rest)
	})
}
