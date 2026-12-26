// Package harbor holds the types of the Harbor Scanner Adapter API v1.
package harbor

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/container-registry/harbor-scanner-snyk/pkg/registry"
)

// Severity represents the severity of an image or component in terms of vulnerability.
type Severity int

// The severities Harbor accepts, in ascending order so that a report severity
// is the maximum of its item severities.
const (
	_ Severity = iota
	// SevNone is the report severity of an artifact without vulnerabilities.
	SevNone
	SevUnknown
	SevNegligible
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

var severityToString = map[Severity]string{
	SevNone:       "None",
	SevUnknown:    "Unknown",
	SevNegligible: "Negligible",
	SevLow:        "Low",
	SevMedium:     "Medium",
	SevHigh:       "High",
	SevCritical:   "Critical",
}

var stringToSeverity = map[string]Severity{
	"None":       SevNone,
	"Unknown":    SevUnknown,
	"Negligible": SevNegligible,
	"Low":        SevLow,
	"Medium":     SevMedium,
	"High":       SevHigh,
	"Critical":   SevCritical,
}

// String returns the Harbor name of the severity. A value outside the declared
// set is "Unknown", because Harbor cannot parse an empty severity.
func (s Severity) String() string {
	if name, ok := severityToString[s]; ok {
		return name
	}
	return severityToString[SevUnknown]
}

// MarshalJSON marshals the Severity enum value as a quoted JSON string.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON unmarshals a quoted JSON string to the Severity enum value.
// An unrecognized name becomes SevUnknown.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var value string
	if err := json.Unmarshal(b, &value); err != nil {
		return err
	}
	severity, ok := stringToSeverity[value]
	if !ok {
		severity = SevUnknown
	}
	*s = severity
	return nil
}

// CapabilityType is the kind of scan a capability covers.
type CapabilityType string

// CapabilityTypeVulnerability is the only capability of the adapter.
const CapabilityTypeVulnerability CapabilityType = "vulnerability"

// Error is the error body of the API.
type Error struct {
	HTTPCode int    `json:"-"`
	Message  string `json:"message"`
}

type Registry struct {
	URL           string `json:"url"`
	Authorization string `json:"authorization"`
}

type Artifact struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	MimeType   string `json:"mime_type,omitempty"`
}

type ScanRequest struct {
	Registry     Registry     `json:"registry"`
	Artifact     Artifact     `json:"artifact"`
	Capabilities []Capability `json:"enabled_capabilities"`
}

// GetImageRef returns the image reference for this ScanRequest and whether the
// registry is served over plain HTTP. The host and port are in the form of
// registry.NormalizeURL.
// Example: core.harbor.domain:443/scanners/mysql@sha256:3b00a364fb74246ca119d16111eb62f7302b2ff66d51e373c2bb209f8a1f3b9e
func (c ScanRequest) GetImageRef() (imageRef string, nonSSL bool, err error) {
	registryURL, err := registry.NormalizeURL(c.Registry.URL)
	if err != nil {
		return "", false, fmt.Errorf("parsing registry URL: %w", err)
	}
	scheme, authority, _ := strings.Cut(registryURL, "://")
	return fmt.Sprintf("%s/%s@%s", authority, c.Artifact.Repository, c.Artifact.Digest), scheme == "http", nil
}

type ScanResponse struct {
	ID string `json:"id"`
}

type ScanReport struct {
	GeneratedAt     time.Time           `json:"generated_at"`
	Artifact        Artifact            `json:"artifact"`
	Scanner         Scanner             `json:"scanner"`
	Severity        Severity            `json:"severity,omitempty"`
	Vulnerabilities []VulnerabilityItem `json:"vulnerabilities,omitempty"`
}

type CVSSDetails struct {
	ScoreV2  *float32 `json:"score_v2,omitempty"`
	ScoreV3  *float32 `json:"score_v3,omitempty"`
	VectorV2 string   `json:"vector_v2"`
	VectorV3 string   `json:"vector_v3"`
}

// VulnerabilityItem is one finding in the vulnerability report.
type VulnerabilityItem struct {
	ID               string         `json:"id"`
	Pkg              string         `json:"package"`
	Version          string         `json:"version"`
	Status           string         `json:"status,omitempty"`
	FixVersion       string         `json:"fix_version,omitempty"`
	Severity         Severity       `json:"severity"`
	Description      string         `json:"description"`
	Links            []string       `json:"links"`
	PreferredCVSS    *CVSSDetails   `json:"preferred_cvss,omitempty"`
	CweIDs           []string       `json:"cwe_ids,omitempty"`
	VendorAttributes map[string]any `json:"vendor_attributes,omitempty"`
}

type ScannerAdapterMetadata struct {
	Scanner      Scanner           `json:"scanner"`
	Capabilities []Capability      `json:"capabilities"`
	Properties   map[string]string `json:"properties"`
}

type Scanner struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
}

type Capability struct {
	Type              CapabilityType `json:"type"`
	ConsumesMIMETypes []string       `json:"consumes_mime_types"`
	ProducesMIMETypes []MIMEType     `json:"produces_mime_types"`
}
