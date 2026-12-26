package harbor

import (
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"slices"
	"strings"
)

// MIMEType is a MIME type with its parameters.
type MIMEType struct {
	Type    string
	Subtype string
	Params  map[string]string
}

// The MIME types of the Harbor Scanner Adapter API.
var (
	MimeTypeOCIImageManifest            = newMIMEType("vnd.oci.image.manifest.v1+json", "")
	MimeTypeDockerImageManifestV2       = newMIMEType("vnd.docker.distribution.manifest.v2+json", "")
	MimeTypeScanResponse                = newMIMEType("vnd.scanner.adapter.scan.response+json", "1.0")
	MimeTypeSecurityVulnerabilityReport = newMIMEType("vnd.security.vulnerability.report", "1.1")
	MimeTypeMetadata                    = newMIMEType("vnd.scanner.adapter.metadata+json", "1.0")
	MimeTypeError                       = newMIMEType("vnd.scanner.adapter.error+json", "1.0")
)

func newMIMEType(subtype, version string) MIMEType {
	mt := MIMEType{Type: "application", Subtype: subtype}
	if version != "" {
		mt.Params = map[string]string{"version": version}
	}
	return mt
}

func (mt MIMEType) MarshalJSON() ([]byte, error) {
	return json.Marshal(mt.String())
}

func (mt *MIMEType) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	return mt.Parse(s)
}

func (mt MIMEType) String() string {
	if mt.Type == "" || mt.Subtype == "" {
		return ""
	}
	s := mt.Type + "/" + mt.Subtype
	if len(mt.Params) == 0 {
		return s
	}
	params := make([]string, 0, len(mt.Params))
	for _, k := range slices.Sorted(maps.Keys(mt.Params)) {
		params = append(params, k+"="+mt.Params[k])
	}
	return s + "; " + strings.Join(params, ";")
}

// Parse resolves value to the vulnerability report, the only report type the
// adapter produces. An empty value or "*/*" selects it too. The version parameter
// may be left out, but a version the adapter does not produce is an error.
func (mt *MIMEType) Parse(value string) error {
	if value == "" || value == "*/*" {
		*mt = MimeTypeSecurityVulnerabilityReport
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil {
		return fmt.Errorf("unsupported mime type: %s: %w", value, err)
	}
	report := MimeTypeSecurityVulnerabilityReport
	version, hasVersion := params["version"]
	if mediaType != report.Type+"/"+report.Subtype || (hasVersion && version != report.Params["version"]) {
		return fmt.Errorf("unsupported mime type: %s", value)
	}
	*mt = report
	return nil
}

// Equal reports whether both MIME types have the same type, subtype and parameters.
func (mt MIMEType) Equal(other MIMEType) bool {
	return mt.Type == other.Type && mt.Subtype == other.Subtype && maps.Equal(mt.Params, other.Params)
}
