package snyk

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/queue"
	fakesnyk "github.com/container-registry/harbor-scanner-snyk/test/fake-snyk-server"
)

var alpine = OS{id: "alpine", version: "3.19.1"}

// assertUserError checks that a scan fails at once, with a reason for the user.
func assertUserError(t *testing.T, err error) {
	t.Helper()
	var userErr queue.UserError
	require.ErrorAs(t, err, &userErr)
	assert.NotEmpty(t, userErr.UserReason())
	var retryable interface{ Retryable() bool }
	require.ErrorAs(t, err, &retryable)
	assert.False(t, retryable.Retryable())
}

func TestParseResultOfCLI(t *testing.T) {
	for mode, findings := range map[string]int{
		fakesnyk.CLIClean: 0, fakesnyk.CLIFindings: 4,
		fakesnyk.CLIError: -1, fakesnyk.CLIUnsupported: -1, fakesnyk.CLICutOff: -1,
	} {
		t.Run(mode, func(t *testing.T) {
			path, err := fakesnyk.CLI(t.TempDir(), mode)
			require.NoError(t, err)
			out, _ := exec.CommandContext(t.Context(), path).Output()
			result, err := ParseResult(out, alpine)
			if findings < 0 {
				assertUserError(t, err)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.Len(t, result.Applications, 1)
			assert.Equal(t, "/app/package.json", result.Applications[0].TargetFile)
			assert.Equal(t, findings, len(result.Vulnerabilities)+len(result.Applications[0].Vulnerabilities))
		})
	}
}

func TestParseResult(t *testing.T) {
	const clean = `{"ok":true,"packageManager":"apk","vulnerabilities":[]}`
	for name, tc := range map[string]struct {
		output string
		os     OS
		ok     bool
	}{
		"clean":                    {clean, alpine, true},
		"space around":             {"\n" + clean + "\n", alpine, true},
		"findings":                 {`{"ok":false,"packageManager":"deb","vulnerabilities":[{}]}`, alpine, true},
		"findings below threshold": {`{"ok":true,"packageManager":"rpm","vulnerabilities":[{}]}`, alpine, true},
		"clean, unknown OS":        {clean, OS{}, false},
		"empty":                    {"", alpine, false},
		"null":                     {"null", alpine, false},
		"empty object":             {"{}", alpine, false},
		"array":                    {"[" + clean + "]", alpine, false},
		"text after it":            {clean + "x", alpine, false},
		"two results":              {clean + clean, alpine, false},
		"no ok":                    {`{"packageManager":"apk","vulnerabilities":[]}`, alpine, false},
		"no list":                  {`{"ok":true,"packageManager":"apk"}`, alpine, false},
		"null list":                {`{"ok":true,"packageManager":"apk","vulnerabilities":null}`, alpine, false},
		"not ok without findings":  {`{"ok":false,"packageManager":"apk","vulnerabilities":[]}`, alpine, false},
		"no package manager":       {`{"ok":true,"vulnerabilities":[]}`, alpine, false},
		"no OS packages":           {`{"ok":true,"packageManager":"linux","vulnerabilities":[]}`, alpine, false},
		"error":                    {`{"ok":true,"packageManager":"apk","vulnerabilities":[],"error":"x"}`, alpine, false},
		"app error":                {strings.Replace(clean, "}", `,"applications":[{"ok":false,"error":"x"}]}`, 1), alpine, false},
		"incomplete app":           {strings.Replace(clean, "}", `,"applications":[{"ok":true}]}`, 1), alpine, false},
		"null app":                 {strings.Replace(clean, "}", `,"applications":[null]}`, 1), alpine, false},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := ParseResult([]byte(tc.output), tc.os)
			if !tc.ok {
				assertUserError(t, err)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}

// An image without OS data needs an application in the result.
func TestParseResultWithoutOS(t *testing.T) {
	const app = `{"ok":true,"packageManager":"gomodules","targetFile":"/app","vulnerabilities":[]}`
	for name, tc := range map[string]struct {
		output, reason string // no reason: accepted
	}{
		"application":            {`{"ok":true,"packageManager":"linux","vulnerabilities":[],"applications":[` + app + `]}`, ""},
		"nothing recognised":     {`{"ok":true,"packageManager":"linux","vulnerabilities":[]}`, "Snyk has no data for this kind of image"},
		"empty list":             {`{"ok":true,"packageManager":"linux","vulnerabilities":[],"applications":[]}`, "Snyk has no data for this kind of image"},
		"broken application":     {`{"ok":true,"packageManager":"linux","vulnerabilities":[],"applications":[{"ok":true}]}`, "the Snyk CLI did not return a complete result"},
		"packages of unknown OS": {`{"ok":true,"packageManager":"apk","vulnerabilities":[],"applications":[` + app + `]}`, "the Linux distribution of the image is not known"},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := ParseResult([]byte(tc.output), noDistribution)
			if tc.reason == "" {
				require.NoError(t, err)
				assert.Len(t, result.Applications, 1)
				return
			}
			assertUserError(t, err)
			assert.Nil(t, result)
			var scanErr *ScanError
			require.ErrorAs(t, err, &scanErr)
			assert.Equal(t, tc.reason, scanErr.Reason)
		})
	}
	t.Run("a distribution without packages is refused", func(t *testing.T) {
		_, err := ParseResult([]byte(`{"ok":true,"packageManager":"linux","vulnerabilities":[],"applications":[`+app+`]}`), alpine)
		assertUserError(t, err)
	})
}

// Every shorter part of a result must fail.
func TestParseResultCutOff(t *testing.T) {
	path, err := fakesnyk.CLI(t.TempDir(), fakesnyk.CLIClean)
	require.NoError(t, err)
	out, err := exec.CommandContext(t.Context(), path).Output()
	require.NoError(t, err)
	out = []byte(strings.TrimSpace(string(out)))
	for i := range out {
		_, err := ParseResult(out[:i], alpine)
		require.Error(t, err, "%d bytes", i)
	}
}
