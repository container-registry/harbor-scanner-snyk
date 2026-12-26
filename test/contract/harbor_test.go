package contract

import (
	"errors"
	"fmt"
	"slices"
)

// The types and rules in this file are copied from goharbor/harbor,
// src/pkg/scan/rest/v1/models.go and spec.go (Apache License 2.0), without
// Harbor's error package. Harbor refuses a scanner whose metadata fails
// Validate. Keep the copy as it is, so that the test fails when the adapter
// and Harbor drift apart.

const (
	MimeTypeDockerArtifact             = "application/vnd.docker.distribution.manifest.v2+json"
	MimeTypeNativeReport               = "application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0"
	MimeTypeSBOMReport                 = "application/vnd.security.sbom.report+json; version=1.0"
	MimeTypeGenericVulnerabilityReport = "application/vnd.security.vulnerability.report; version=1.1"
)

var supportedMimeTypes = []string{
	MimeTypeNativeReport,
	MimeTypeGenericVulnerabilityReport,
	MimeTypeSBOMReport,
}

type Scanner struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
}

type ScannerCapability struct {
	Type              string   `json:"type"`
	ConsumesMimeTypes []string `json:"consumes_mime_types"`
	ProducesMimeTypes []string `json:"produces_mime_types"`
}

type ScannerAdapterMetadata struct {
	Scanner      *Scanner             `json:"scanner"`
	Capabilities []*ScannerCapability `json:"capabilities"`
	Properties   map[string]string    `json:"properties"`
}

func (md *ScannerAdapterMetadata) Validate() error {
	if md.Scanner == nil ||
		len(md.Scanner.Name) == 0 ||
		len(md.Scanner.Version) == 0 ||
		len(md.Scanner.Vendor) == 0 {
		return errors.New("invalid scanner in metadata")
	}

	if len(md.Capabilities) == 0 {
		return errors.New("invalid capabilities in metadata")
	}

	for _, ca := range md.Capabilities {
		found := slices.Contains(ca.ConsumesMimeTypes, MimeTypeDockerArtifact)
		if !found {
			return fmt.Errorf("missing %s in consumes_mime_types", MimeTypeDockerArtifact)
		}

		found = slices.ContainsFunc(ca.ProducesMimeTypes, func(pm string) bool {
			return isSupportedMimeType(pm)
		})
		if !found {
			return fmt.Errorf("missing %s or %s in produces_mime_types", MimeTypeNativeReport, MimeTypeGenericVulnerabilityReport)
		}
	}

	return nil
}

func isSupportedMimeType(mimeType string) bool {
	return slices.Contains(supportedMimeTypes, mimeType)
}
