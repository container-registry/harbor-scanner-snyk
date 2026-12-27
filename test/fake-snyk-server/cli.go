package fakesnyk

import (
	"errors"
	"os"
	"path/filepath"
)

// Names of what the fake CLI can do. The texts of the errors from refused to
// no-connection are the ones that CLI v1.1310.0 printed with the fake server or
// without a server.
const (
	CLIClean        = "clean"         // complete result, exit 0
	CLIFindings     = "findings"      // complete result, exit 1
	CLINoFindings   = "no-findings"   // complete result without findings, exit 1
	CLIError        = "error"         // error as JSON, the token in stderr, exit 2
	CLIResultError  = "result-error"  // complete result, exit 2
	CLIUnsupported  = "unsupported"   // error as JSON, exit 3
	CLIRefused      = "refused"       // the answer was 401 or 403, exit 2
	CLILimit        = "limit"         // the answer was 429, exit 2
	CLIServerError  = "server-error"  // the answer was 500, exit 2
	CLINoAnswer     = "no-answer"     // unknown host, or the connection broke, exit 2
	CLINoConnection = "no-connection" // the connection was refused, exit 2
	CLITimeout      = "timeout"       // no output, exit 69
	CLIKilled       = "killed"        // ends by SIGKILL
	CLICutOff       = "cut-off"       // half a clean result, exit 0
	CLIHang         = "hang"          // no output, no end
	CLIHangChild    = "hang-child"    // the same with a child process, its id is in the file child
	CLIHuge         = "huge"          // 100 MiB of valid JSON, exit 0
)

// CLI returns the path of a fake Snyk CLI that behaves as mode says, whatever
// its arguments are. dir must be a temporary directory of the test. The CLI writes
// its arguments and its environment to the files args and env there.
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
