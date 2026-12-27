package snyk

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

// severities maps the names of Snyk.
var severities = map[string]harbor.Severity{
	"low":      harbor.SevLow,
	"medium":   harbor.SevMedium,
	"high":     harbor.SevHigh,
	"critical": harbor.SevCritical,
}

const (
	// attributeAdvisory names the vendor attribute with the Snyk id of a finding
	// that is reported under a CVE id.
	attributeAdvisory = "advisory_id"
	// attributeCVSS names the vendor attribute that the portal of Harbor shows in
	// its CVSS3 column. It maps the source of a score to a cvssAttribute.
	attributeCVSS = "CVSS"
)

// cvssAttribute has the names that Harbor reads.
type cvssAttribute struct {
	V3Vector string   `json:"V3Vector,omitempty"`
	V3Score  *float32 `json:"V3Score,omitempty"`
}

// finding is one entry of the vulnerabilities as the CLI writes it.
type finding struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	FixedIn     string `json:"nearestFixedInVersion"`
	Identifiers struct {
		CVE []string `json:"CVE"`
		CWE []string `json:"CWE"`
	} `json:"identifiers"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	CVSSv3    string   `json:"CVSSv3"` // the vector
	CVSSScore *float32 `json:"cvssScore"`
}

// itemKey is what tells two vulnerabilities of a report apart.
type itemKey struct{ id, pkg, version string }

// Report returns the result as the vulnerability report of Harbor, first the OS
// packages and then the applications. A result that is not from ParseResult, or a
// finding without an id or a package, is an error: the report must not have fewer
// vulnerabilities than Snyk found.
func (r *Result) Report(artifact harbor.Artifact, scanner harbor.Scanner, generatedAt time.Time) (harbor.ScanReport, error) {
	if r == nil {
		return harbor.ScanReport{}, incomplete(errors.New("no result"))
	}
	severity := harbor.SevNone
	items := []harbor.VulnerabilityItem{}
	index := map[itemKey]int{}
	for _, project := range append([]Project{r.Project}, r.Applications...) {
		if project.PackageManager == "" {
			return harbor.ScanReport{}, incomplete(errors.New("a project without a package manager"))
		}
		// ParseResult always sets the list, also for a project without findings.
		if project.Vulnerabilities == nil {
			return harbor.ScanReport{}, incomplete(errors.New("a project without a list of vulnerabilities"))
		}
		for _, raw := range project.Vulnerabilities {
			var f finding
			if err := json.Unmarshal(raw, &f); err != nil {
				return harbor.ScanReport{}, incomplete(err)
			}
			if f.ID == "" || f.Name == "" {
				return harbor.ScanReport{}, incomplete(errors.New("a finding without an id or a package"))
			}
			for _, item := range f.items() {
				severity = max(severity, item.Severity)
				key := itemKey{item.ID, item.Pkg, item.Version}
				if i, ok := index[key]; ok {
					items[i] = merge(items[i], item)
					continue
				}
				index[key] = len(items)
				items = append(items, item)
			}
		}
	}
	return harbor.ScanReport{
		GeneratedAt:     generatedAt,
		Artifact:        artifact,
		Scanner:         scanner,
		Severity:        severity,
		Vulnerabilities: items,
	}, nil
}

// merge returns the more severe of two items with the same key. It has the fixed
// version of the other one if it has none.
func merge(a, b harbor.VulnerabilityItem) harbor.VulnerabilityItem {
	if b.Severity > a.Severity {
		a, b = b, a
	}
	if a.FixVersion == "" {
		a.FixVersion = b.FixVersion
	}
	return a
}

// items returns one item for each CVE of the finding, because the allowlists of
// Harbor work on CVE ids. A finding without a CVE has its Snyk id.
func (f finding) items() []harbor.VulnerabilityItem {
	var ids []string
	for _, id := range f.Identifiers.CVE {
		if strings.HasPrefix(id, "CVE-") && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	attributes := map[string]any{}
	if len(ids) == 0 {
		ids = []string{f.ID}
	} else {
		attributes[attributeAdvisory] = f.ID
	}

	item := harbor.VulnerabilityItem{
		Pkg:         f.Name,
		Version:     f.Version,
		FixVersion:  f.FixedIn,
		Severity:    harbor.SevUnknown,
		Description: f.Description,
		Links:       []string{},
	}
	if severity, ok := severities[f.Severity]; ok {
		item.Severity = severity
	}
	if item.Description == "" {
		item.Description = f.Title
	}
	if len(f.Identifiers.CWE) > 0 {
		item.CweIDs = f.Identifiers.CWE
	}
	for _, reference := range f.References {
		if reference.URL != "" && !slices.Contains(item.Links, reference.URL) {
			item.Links = append(item.Links, reference.URL)
		}
	}
	// The score has no version of its own. Harbor has no field for version 4.
	if strings.HasPrefix(f.CVSSv3, "CVSS:3.") {
		item.PreferredCVSS = &harbor.CVSSDetails{ScoreV3: f.CVSSScore, VectorV3: f.CVSSv3}
		attributes[attributeCVSS] = map[string]cvssAttribute{"snyk": {V3Vector: f.CVSSv3, V3Score: f.CVSSScore}}
	}
	if len(attributes) > 0 {
		item.VendorAttributes = attributes
	}

	items := make([]harbor.VulnerabilityItem, 0, len(ids))
	for _, id := range ids {
		item.ID = id
		items = append(items, item)
	}
	return items
}
