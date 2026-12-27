package snyk

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

const (
	// maxOutput bounds the result of the CLI, which is kept in memory.
	maxOutput = 64 << 20
	// maxDiagnostics bounds what is kept of its standard error output.
	maxDiagnostics = 64 << 10
)

// inheritedVariables are the only variables that the CLI gets from the environment of
// the adapter: proxies and certificate authorities.
var inheritedVariables = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
}

// Scan pulls the image of the request, tests it with the Snyk CLI and returns the
// report. Each call uses up tests of the Snyk plan, unless it fails before the CLI runs.
// The error is a *ScanError, or the one of ctx if the scan was canceled. No
// credential of the request or of Snyk is in it.
func Scan(ctx context.Context, config etc.Snyk, request harbor.ScanRequest, scanner harbor.Scanner) (harbor.ScanReport, error) {
	ctx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()
	token, err := config.Token()
	if err != nil {
		return harbor.ScanReport{}, &ScanError{Reason: "the adapter has no usable Snyk token, see the adapter log", Err: err}
	}
	image, err := PullImage(ctx, request, config.MaxImageSize)
	if err != nil {
		return harbor.ScanReport{}, err
	}
	defer image.Remove()
	result, err := image.test(ctx, config, string(token))
	if err != nil {
		return harbor.ScanReport{}, err
	}
	return result.Report(request.Artifact, scanner, time.Now().UTC())
}

// test runs the CLI on the archive.
func (i *Image) test(ctx context.Context, config etc.Snyk, token string) (*Result, error) {
	home := filepath.Join(i.dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return nil, &ScanError{Reason: "the adapter could not store the image, see the adapter log", Err: err, Temporary: true}
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	stdout := &limitedBuffer{limit: maxOutput, full: stop}
	stderr := &limitedBuffer{limit: maxDiagnostics}

	// Every user of the host can see the arguments. None of them is from the request.
	cmd := exec.CommandContext(runCtx, config.CLI, "container", "test", "--json", "docker-archive:"+i.Archive)
	cmd.Dir = home // The CLI reads a policy file from the current directory.
	cmd.Env = environment(home, config.APIURL, token)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = time.Second
	killGroupOnCancel(cmd)
	err := cmd.Run()

	if text := strings.TrimSpace(stderr.kept.String()); text != "" {
		slog.Info("The Snyk CLI wrote diagnostics", slog.String("text", mask(text, token)))
	}
	switch ctxErr := ctx.Err(); {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return nil, &ScanError{Reason: "the Snyk CLI did not finish within the time limit of the scan"}
	case ctxErr != nil:
		return nil, ctxErr
	case stdout.exceeded:
		return nil, &ScanError{Reason: "the result of the Snyk CLI is too large"}
	}
	code := 0
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		code = exit.ExitCode()
	} else if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return nil, &ScanError{Reason: "the adapter has no Snyk CLI, see the adapter log", Err: err}
	} else if err != nil {
		return nil, &ScanError{Reason: "the Snyk CLI could not be run, see the adapter log", Err: err}
	}
	if code != 0 && code != 1 {
		return nil, exitError(code, stdout.kept.Bytes(), token)
	}
	result, err := ParseResult(stdout.kept.Bytes(), i.OS)
	if err != nil {
		return nil, err
	}
	if code == 1 && !result.hasFindings() {
		return nil, incomplete(errors.New("exit code 1, but no vulnerabilities"))
	}
	return result, nil
}

func (r *Result) hasFindings() bool {
	count := len(r.Vulnerabilities)
	for _, app := range r.Applications {
		count += len(app.Vulnerabilities)
	}
	return count > 0
}

// environment returns the complete environment of the CLI. There is no PATH, so the
// CLI does not look for Docker.
func environment(home, apiURL, token string) []string {
	env := []string{
		"HOME=" + home, "TMPDIR=" + home, "XDG_CACHE_HOME=" + home, "XDG_CONFIG_HOME=" + home,
		"DOCKER_CONFIG=" + home, "REGISTRY_AUTH_FILE=" + filepath.Join(home, "auth.json"),
		"SNYK_TOKEN=" + token, "SNYK_DISABLE_ANALYTICS=1",
	}
	if apiURL != "" {
		env = append(env, "SNYK_API="+apiURL)
	}
	if strings.HasPrefix(apiURL, "http://") {
		env = append(env, "SNYK_HTTP_PROTOCOL_UPGRADE=0") // else the CLI uses https
	}
	for _, name := range inheritedVariables {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// failures maps what the CLI says to the reason for the user. The CLI has the same
// text for a used-up plan and for too many requests, so neither is tried again.
var failures = []struct {
	marker, reason string
	temporary      bool
}{
	{"Authentication failed", "Snyk refused the token of the adapter", false},
	{"Failed to get vulns", "Snyk refused the test, the test limit of the Snyk plan may be used up", false},
	{"Internal server error", "Snyk could not run the test because of an error on its side", false},
	// The CLI also says this if a host name is unknown. Snyk can have the request, so
	// another attempt can use up another test.
	{"socket hang up", "the adapter got no answer from Snyk", false},
	// Nothing was sent, so Snyk counted no test.
	{"ECONNREFUSED", "Snyk cannot be reached from the adapter", true},
}

// exitError returns the error for an exit code that means no result.
func exitError(code int, output []byte, token string) error {
	var answer struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(output, &answer) // The exit code is enough.
	scanErr := &ScanError{Err: errors.New(mask(cmp.Or(answer.Error, "no error text"), token))}
	switch code {
	case -1:
		scanErr.Reason = "the Snyk CLI was killed, most likely because it ran out of memory"
	case 3:
		scanErr.Reason = "Snyk found nothing in the image that it can test"
	case 69:
		scanErr.Reason = "the Snyk CLI ended the test because of its own time limit"
	default:
		scanErr.Reason = "the Snyk CLI failed, see the adapter log"
		for _, failure := range failures {
			if strings.Contains(answer.Error, failure.marker) {
				scanErr.Reason, scanErr.Temporary = failure.reason, failure.temporary
				break
			}
		}
	}
	return scanErr
}

// limitedBuffer keeps the first bytes, up to the limit, and drops the rest.
type limitedBuffer struct {
	// kept is no embedded field: its ReadFrom would get around Write.
	kept     bytes.Buffer
	limit    int
	full     func() // called when something is dropped, can be nil
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n, _ := b.kept.Write(p[:min(len(p), b.limit-b.kept.Len())])
	if n < len(p) {
		b.exceeded = true
		if b.full != nil {
			b.full()
		}
	}
	return len(p), nil
}
