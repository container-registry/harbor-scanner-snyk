package snyk

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	fakesnyk "github.com/container-registry/harbor-scanner-snyk/test/fake-snyk-server"
)

var (
	testArtifact = harbor.Artifact{Repository: "library/example", Digest: "sha256:abc"}
	testScanner  = harbor.Scanner{Name: "Snyk", Vendor: "Snyk", Version: "1.2.3"}
	testTime     = time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
)

// output is what the CLI prints for the given findings in the OS packages and in
// one application.
func output(osFindings, appFindings string) string {
	project := func(manager, findings, more string) string {
		ok := "false"
		if findings == "" {
			ok = "true"
		}
		return `{"ok":` + ok + `,"packageManager":"` + manager + `","vulnerabilities":[` + findings + `]` + more + `}`
	}
	return project("apk", osFindings, `,"applications":[`+project("npm", appFindings, "")+`]`)
}

func report(t *testing.T, osFindings, appFindings string) (harbor.ScanReport, error) {
	t.Helper()
	result, err := ParseResult([]byte(output(osFindings, appFindings)), alpine)
	require.NoError(t, err)
	return result.Report(testArtifact, testScanner, testTime)
}

// A result that did not pass ParseResult must not become a report without
// vulnerabilities.
func TestReportOfInvalidResult(t *testing.T) {
	const good = `{"id":"SNYK-1","name":"a","version":"1","severity":"low"}`
	fromFinding := func(finding string) *Result {
		result, err := ParseResult([]byte(output(good, finding)), alpine)
		require.NoError(t, err)
		return result
	}
	for name, result := range map[string]*Result{
		"nil":                 nil,
		"zero":                {},
		"zero application":    {Project: Project{PackageManager: "apk"}, Applications: []Project{{}}},
		"no list":             {Project: Project{PackageManager: "apk"}},
		"no application list": {Project: Project{PackageManager: "apk", Vulnerabilities: []json.RawMessage{}}, Applications: []Project{{PackageManager: "npm"}}},
		"finding is null":     fromFinding(`null`),
		"finding is a text":   fromFinding(`"SNYK-2"`),
		"finding is empty":    fromFinding(`{}`),
		"no id":               fromFinding(`{"name":"a","version":"1","severity":"high"}`),
		"no id, but a CVE":    fromFinding(`{"name":"a","version":"1","identifiers":{"CVE":["CVE-1"]}}`),
		"no package":          fromFinding(`{"id":"SNYK-2","version":"1","severity":"high"}`),
		"severity, not text":  fromFinding(`{"id":"SNYK-2","name":"a","version":"1","severity":3}`),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := result.Report(testArtifact, testScanner, testTime)
			assertUserError(t, err)
			assert.Zero(t, got)
		})
	}
}

func TestReportOfCleanResult(t *testing.T) {
	got, err := report(t, "", "")
	require.NoError(t, err)
	assert.Equal(t, harbor.ScanReport{
		GeneratedAt: testTime, Artifact: testArtifact, Scanner: testScanner,
		Severity: harbor.SevNone, Vulnerabilities: []harbor.VulnerabilityItem{},
	}, got)
}

// The CLI prints the finding on two paths, for the OS packages and again for the
// application.
func TestReportOfCLI(t *testing.T) {
	path, err := fakesnyk.CLI(t.TempDir(), fakesnyk.CLIFindings)
	require.NoError(t, err)
	out, _ := exec.CommandContext(t.Context(), path).Output()
	result, err := ParseResult(out, alpine)
	require.NoError(t, err)
	got, err := result.Report(testArtifact, testScanner, testTime)
	require.NoError(t, err)

	score := float32(5.3)
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
	assert.Equal(t, harbor.ScanReport{
		GeneratedAt: testTime, Artifact: testArtifact, Scanner: testScanner, Severity: harbor.SevMedium,
		Vulnerabilities: []harbor.VulnerabilityItem{{
			ID: "CVE-2099-0001", Pkg: "examplelib/libexample", Version: "1.2.3-r0", FixVersion: "1.2.4-r0",
			Severity:      harbor.SevMedium,
			Description:   "Made-up finding for tests. The package does not exist.",
			Links:         []string{"https://example.com/advisories/1"},
			PreferredCVSS: &harbor.CVSSDetails{ScoreV3: &score, VectorV3: vector},
			CweIDs:        []string{"CWE-0"},
			VendorAttributes: map[string]any{
				"advisory_id": "FAKE-LINUX-EXAMPLELIB-1",
				"CVSS":        map[string]cvssAttribute{"snyk": {V3Score: &score, V3Vector: vector}},
			},
		}},
	}, got)
}

func TestReportSeverity(t *testing.T) {
	for severity, want := range map[string]harbor.Severity{
		`"low"`: harbor.SevLow, `"medium"`: harbor.SevMedium, `"high"`: harbor.SevHigh, `"critical"`: harbor.SevCritical,
		`"new"`: harbor.SevUnknown, `"none"`: harbor.SevUnknown, `""`: harbor.SevUnknown, `null`: harbor.SevUnknown,
	} {
		got, err := report(t, `{"id":"SNYK-1","name":"a","version":"1","severity":`+severity+`}`, "")
		require.NoError(t, err)
		require.Len(t, got.Vulnerabilities, 1, severity)
		assert.Equal(t, want, got.Vulnerabilities[0].Severity, severity)
		assert.Equal(t, want, got.Severity, severity)
	}
}

// Each case is one finding with some more keys. want has the items that it gives,
// without the fields that are the same in each case.
func TestReportFields(t *testing.T) {
	score := float32(0)
	advisory := map[string]any{"advisory_id": "SNYK-1"}
	for name, tc := range map[string]struct {
		keys string
		want []harbor.VulnerabilityItem
	}{
		"nothing more":    {``, []harbor.VulnerabilityItem{{ID: "SNYK-1"}}},
		"no CVE":          {`,"identifiers":{"CVE":[],"CWE":[]}`, []harbor.VulnerabilityItem{{ID: "SNYK-1"}}},
		"not a CVE":       {`,"identifiers":{"CVE":["","TEMP-1"]}`, []harbor.VulnerabilityItem{{ID: "SNYK-1"}}},
		"one CVE":         {`,"identifiers":{"CVE":["CVE-1"]}`, []harbor.VulnerabilityItem{{ID: "CVE-1", VendorAttributes: advisory}}},
		"the same twice":  {`,"identifiers":{"CVE":["CVE-1","CVE-1"]}`, []harbor.VulnerabilityItem{{ID: "CVE-1", VendorAttributes: advisory}}},
		"several CVEs":    {`,"identifiers":{"CVE":["CVE-2","CVE-1"]}`, []harbor.VulnerabilityItem{{ID: "CVE-2", VendorAttributes: advisory}, {ID: "CVE-1", VendorAttributes: advisory}}},
		"CWEs":            {`,"identifiers":{"CWE":["CWE-1","CWE-2"]}`, []harbor.VulnerabilityItem{{ID: "SNYK-1", CweIDs: []string{"CWE-1", "CWE-2"}}}},
		"fixed":           {`,"nearestFixedInVersion":"2"`, []harbor.VulnerabilityItem{{ID: "SNYK-1", FixVersion: "2"}}},
		"fixed is null":   {`,"nearestFixedInVersion":null`, []harbor.VulnerabilityItem{{ID: "SNYK-1"}}},
		"links":           {`,"references":[{"url":"https://b"},{"title":"x"},{"url":"https://a"},{"url":"https://b"}]`, []harbor.VulnerabilityItem{{ID: "SNYK-1", Links: []string{"https://b", "https://a"}}}},
		"only a title":    {`,"title":"T"`, []harbor.VulnerabilityItem{{ID: "SNYK-1", Description: "T"}}},
		"description":     {`,"title":"T","description":"D"`, []harbor.VulnerabilityItem{{ID: "SNYK-1", Description: "D"}}},
		"score, no CVSS":  {`,"cvssScore":9`, []harbor.VulnerabilityItem{{ID: "SNYK-1"}}},
		"CVSS 4 is not 3": {`,"cvssScore":9,"CVSSv3":"CVSS:4.0/AV:N"`, []harbor.VulnerabilityItem{{ID: "SNYK-1"}}},
		"score of zero": {`,"cvssScore":0,"CVSSv3":"CVSS:3.0/AV:N"`, []harbor.VulnerabilityItem{{
			ID: "SNYK-1", PreferredCVSS: &harbor.CVSSDetails{ScoreV3: &score, VectorV3: "CVSS:3.0/AV:N"},
			VendorAttributes: map[string]any{"CVSS": map[string]cvssAttribute{"snyk": {V3Score: &score, V3Vector: "CVSS:3.0/AV:N"}}},
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			for i := range tc.want {
				tc.want[i].Pkg, tc.want[i].Version, tc.want[i].Severity = "a", "1", harbor.SevHigh
				if tc.want[i].Links == nil {
					tc.want[i].Links = []string{} // Harbor expects a list
				}
			}
			finding := `{"id":"SNYK-1","name":"a","version":"1","severity":"high"` + tc.keys + `}`
			for _, findings := range [][2]string{{finding, ""}, {"", finding}} { // OS package, application
				got, err := report(t, findings[0], findings[1])
				require.NoError(t, err)
				assert.Equal(t, tc.want, got.Vulnerabilities)
			}
		})
	}
}

func TestReportDuplicates(t *testing.T) {
	const (
		low     = `{"id":"SNYK-1","name":"a","version":"1","severity":"low","nearestFixedInVersion":"2","identifiers":{"CVE":["CVE-1"]}}`
		high    = `{"id":"SNYK-2","name":"a","version":"1","severity":"high","identifiers":{"CVE":["CVE-1"]}}`
		version = `{"id":"SNYK-1","name":"a","version":"3","severity":"low","identifiers":{"CVE":["CVE-1"]}}`
		pkg     = `{"id":"SNYK-1","name":"b","version":"1","severity":"low","identifiers":{"CVE":["CVE-1"]}}`
	)
	for _, order := range [][]string{{low, high, version, pkg, low}, {high, version, low, pkg, high}} {
		got, err := report(t, strings.Join(order[:3], ","), strings.Join(order[3:], ","))
		require.NoError(t, err)
		require.Len(t, got.Vulnerabilities, 3)
		// The highest severity counts, and a known fix is kept.
		first := got.Vulnerabilities[0]
		assert.Equal(t, harbor.SevHigh, first.Severity)
		assert.Equal(t, "2", first.FixVersion)
		assert.Equal(t, "SNYK-2", first.VendorAttributes["advisory_id"])
		assert.Equal(t, "3", got.Vulnerabilities[1].Version)
		assert.Equal(t, "b", got.Vulnerabilities[2].Pkg)
		assert.Equal(t, harbor.SevHigh, got.Severity)
	}
}
