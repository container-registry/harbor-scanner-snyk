package snyk

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rootfs(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		// The content of a file is in Uname, to keep the tests short.
		content := h.Uname
		h.Uname, h.Mode, h.Size = "", 0o644, int64(len(content))
		require.NoError(t, tw.WriteHeader(&h))
		_, err := tw.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

func file(name, content string) tar.Header { return tar.Header{Name: name, Uname: content} }

func TestReadOS(t *testing.T) {
	const alpine, debian = "ID=alpine\nVERSION_ID=3.19.1\n", "ID=debian\nVERSION_ID=\"12\"\n"
	link := tar.Header{Name: "etc/os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"}
	for name, tc := range map[string]struct {
		files []tar.Header
		want  string // "" is an error
	}{
		"etc":                 {[]tar.Header{file("etc/os-release", alpine)}, "alpine 3.19.1"},
		"other spellings":     {[]tar.Header{file("./etc/os-release", alpine)}, "alpine 3.19.1"},
		"usr/lib":             {[]tar.Header{file("usr/lib/os-release", debian)}, "debian 12"},
		"link":                {[]tar.Header{link, file("usr/lib/os-release", debian)}, "debian 12"},
		"etc wins":            {[]tar.Header{file("usr/lib/os-release", debian), file("etc/os-release", alpine)}, "alpine 3.19.1"},
		"empty etc":           {[]tar.Header{file("etc/os-release", ""), file("usr/lib/os-release", debian)}, "debian 12"},
		"no version, sid":     {[]tar.Header{file("etc/os-release", "ID=debian\n")}, "debian unstable"},
		"first ID counts":     {[]tar.Header{file("etc/os-release", "ID=wolfi\nID=alpine\n")}, "wolfi unstable"},
		"above the root":      {[]tar.Header{file("../etc/os-release", alpine)}, ""},
		"parent inside":       {[]tar.Header{file("app/../etc/os-release", alpine)}, ""},
		"parent, other file":  {[]tar.Header{file("etc/os-release", alpine), file("../app", "x")}, ""},
		"dots in a name":      {[]tar.Header{file("etc/os-release", alpine), file("app/..data/x..y", "x")}, "alpine 3.19.1"},
		"no OS data":          {[]tar.Header{file("etc/passwd", "ID=alpine"), file("app", "x")}, "no distribution"},
		"no files":            {nil, "no distribution"},
		"link to nothing":     {[]tar.Header{link}, ""},
		"other directory":     {[]tar.Header{file("app/etc/os-release", alpine)}, "no distribution"},
		"empty os-release":    {[]tar.Header{file("etc/os-release", "")}, ""},
		"other release file":  {[]tar.Header{file("etc/debian_version", "12.5\n")}, ""},
		"only apk":            {[]tar.Header{file("lib/apk/db/installed", "x")}, ""},
		"only apk in usr":     {[]tar.Header{file("usr/lib/apk/db/installed", "x")}, ""},
		"only dpkg":           {[]tar.Header{file("var/lib/dpkg/status", "x")}, ""},
		"only distroless":     {[]tar.Header{file("var/lib/dpkg/status.d/base", "x")}, ""},
		"only rpm":            {[]tar.Header{file("var/lib/rpm/rpmdb.sqlite", "x")}, ""},
		"only rpm in usr":     {[]tar.Header{file("usr/lib/sysimage/rpm/Packages.db", "x")}, ""},
		"only chisel":         {[]tar.Header{file("var/lib/chisel/manifest.wall", "x")}, ""},
		"no ID":               {[]tar.Header{file("etc/os-release", "NAME=Alpine\nID_LIKE=alpine\n")}, ""},
		"no ID, good usr/lib": {[]tar.Header{file("etc/os-release", "NAME=x"), file("usr/lib/os-release", debian)}, ""},
		"not on the list":     {[]tar.Header{file("etc/os-release", "ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n")}, ""},
		"too large":           {[]tar.Header{file("etc/os-release", alpine+strings.Repeat("#", maxOSRelease))}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ReadOS(bytes.NewReader(rootfs(t, tc.files...)))
			if tc.want == "" {
				assertUserError(t, err)
				assert.Zero(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.String())
		})
	}

	t.Run("cut-off files", func(t *testing.T) {
		all := rootfs(t, file("etc/os-release", alpine), file("app", strings.Repeat("x", 4096)))
		_, err := ReadOS(bytes.NewReader(all[:3000]))
		assertUserError(t, err)
	})
	t.Run("the reason names the distribution", func(t *testing.T) {
		_, err := ReadOS(bytes.NewReader(rootfs(t, file("etc/os-release", "ID=arch\nVERSION_ID=1\x1b[31m\n"))))
		assert.ErrorContains(t, err, `"arch 1\x1b[31m"`)
	})
}

func TestSupported(t *testing.T) {
	for _, tc := range []struct {
		id, version string
		want        bool
	}{
		{"alpine", "3.19.1", true},
		{"alpine", "3.2.0", true},
		{"alpine", "3.25", true},
		{"alpine", "3.26.0", false},
		{"alpine", "3.1.4", false},
		{"alpine", "3", false},
		{"alpine", "3.23.0_alpha20250612", false}, // edge
		{"alpine", "unstable", false},
		{"debian", "8", true},
		{"debian", "7", false},
		{"debian", "unstable", true},
		{"ubuntu", "24.04", true},
		{"ubuntu", "24.05", false},
		{"ubuntu", "14.04", false}, // the page has only 14.10
		{"rhel", "9.4", true},
		{"rhel", "11.0", false},
		{"rhel", "9.", false},
		{"rhel", "9..1", false},
		{"rhel", "9.1.", false},
		{"rhel", "9.1.2", true},
		{"centos", "7", true},
		{"ol", "8.10", true},
		{"sles", "15", true},
		{"sles", "15.7", true},
		{"sles", "15.8", false},
		{"amzn", "2", true},
		{"amzn", "2018.03", true},
		{"amzn", "2017.09", false},
		{"wolfi", "20230201", true},
		{"chainguard", "unstable", true},
		{"'debian'", "12", false},
		{"Debian", "12", false},
		{"fedora", "40", false},
		{"", "", false},
	} {
		assert.Equal(t, tc.want, supported(tc.id, tc.version), "%s %s", tc.id, tc.version)
	}
}

// ostreeFiles is how an image made from an ostree commit has its os-release: a hard
// link to the entry before it, which has the content.
func ostreeFiles(content string) []tar.Header {
	const object = "sysroot/ostree/repo/objects/ab/cdef.file"
	return []tar.Header{
		{Name: "etc/os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"},
		file(object, content),
		{Name: "usr/lib/os-release", Typeflag: tar.TypeLink, Linkname: object},
	}
}

func TestReadOSHardLink(t *testing.T) {
	const content = "ID=centos\nVERSION_ID=9\n"
	want := "the adapter does not support the layout of the image: its operating system files are hard links, as in images based on ostree"
	for name, files := range map[string][]tar.Header{
		"usr/lib":        ostreeFiles(content),
		"usr/lib, alone": ostreeFiles(content)[1:],
		"etc":            {file("object", content), {Name: "etc/os-release", Typeflag: tar.TypeLink, Linkname: "object"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ReadOS(bytes.NewReader(rootfs(t, files...)))
			assert.Zero(t, got)
			assertScanError(t, err, want, false)
		})
	}
	t.Run("another file has the content", func(t *testing.T) {
		got, err := ReadOS(bytes.NewReader(rootfs(t, append(ostreeFiles(content), file("etc/os-release", content))...)))
		require.NoError(t, err)
		assert.Equal(t, "centos 9", got.String())
	})
}
