package fakesnyk

import (
	"errors"
	"os"
	"path/filepath"
)

// Names of what the fake CLI can do.
const (
	CLIClean       = "clean"       // complete result, exit 0
	CLIFindings    = "findings"    // complete result, exit 1
	CLIError       = "error"       // error as JSON, exit 2
	CLIUnsupported = "unsupported" // error as JSON, exit 3
	CLICutOff      = "cut-off"     // half a clean result, exit 0
	CLIHang        = "hang"        // no output, no end
	CLIHuge        = "huge"        // 100 MiB of valid JSON, exit 0
)

// CLI returns the path of a fake Snyk CLI that behaves as mode says, whatever
// its arguments are. dir must be a temporary directory of the test.
func CLI(dir, mode string) (string, error) {
	root, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		if root == filepath.Dir(root) {
			return "", errors.New("no go.mod above the working directory")
		}
		root = filepath.Dir(root)
	}
	path := filepath.Join(dir, mode)
	return path, os.Symlink(filepath.Join(root, "test", "fake-snyk-server", "testdata", "fake-snyk"), path)
}
