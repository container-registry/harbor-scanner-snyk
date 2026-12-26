package v1

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/http/api"
)

// ErrStopping is the error of an Enqueuer that takes no new scans, because the
// adapter stops.
var ErrStopping = errors.New("the adapter is stopping, start the scan again later")

// Enqueuer starts the scan of a valid request and returns its ID. The request
// holds registry credentials, so neither a log nor an error may include it.
type Enqueuer interface {
	Enqueue(ctx context.Context, request harbor.ScanRequest) (id string, err error)
}

// maxRepositoryLength is the limit of common registries and clients for the
// repository alone. The OCI distribution specification advises registries to stay
// below it together with the host, but a longer reference is valid.
const maxRepositoryLength = 255

var (
	// repositoryPattern is the name grammar of the OCI distribution specification.
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)
	digestPattern     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// scanRequest is the wire form of harbor.ScanRequest. It keeps the report types
// as strings, so that an unknown one is an invalid field and not invalid JSON.
type scanRequest struct {
	Registry     harbor.Registry       `json:"registry"`
	Artifact     harbor.Artifact       `json:"artifact"`
	Capabilities []requestedCapability `json:"enabled_capabilities"`
}

type requestedCapability struct {
	Type              harbor.CapabilityType `json:"type"`
	ProducesMIMETypes []string              `json:"produces_mime_types"`
}

func (h *handler) acceptScanRequest(res http.ResponseWriter, req *http.Request) {
	var wire scanRequest
	if err := h.ReadJSON(res, req, &wire); err != nil {
		h.WriteJSONError(res, *err)
		return
	}
	if err := api.CheckRegistry(h.Registry, wire.Registry.URL); err != nil {
		h.Refusals.Record(req, api.RefusalRegistry)
		h.WriteJSONError(res, *err)
		return
	}
	request, err := wire.validate()
	if err != nil {
		h.WriteJSONError(res, harbor.Error{HTTPCode: http.StatusUnprocessableEntity, Message: err.Error()})
		return
	}

	id, err := h.Enqueuer.Enqueue(req.Context(), request)
	if errors.Is(err, ErrStopping) {
		h.WriteJSONError(res, harbor.Error{HTTPCode: http.StatusServiceUnavailable, Message: ErrStopping.Error()})
		return
	}
	if err != nil {
		slog.Error("Error while enqueuing scan job", slog.String("err", err.Error()))
		h.WriteJSONError(res, harbor.Error{HTTPCode: http.StatusInternalServerError, Message: "cannot enqueue the scan job"})
		return
	}
	h.WriteJSON(res, harbor.ScanResponse{ID: id}, harbor.MimeTypeScanResponse, http.StatusAccepted)
}

// validate checks everything except the registry URL. Its errors do not quote
// the authorization.
func (r scanRequest) validate() (harbor.ScanRequest, error) {
	request := harbor.ScanRequest{Registry: r.Registry, Artifact: r.Artifact}

	if r.Registry.Authorization == "" {
		return request, errors.New("missing registry.authorization")
	}
	parser := http.Request{Header: http.Header{"Authorization": {r.Registry.Authorization}}}
	if username, password, ok := parser.BasicAuth(); !ok || username == "" || password == "" {
		return request, errors.New("invalid registry.authorization: want Basic with a username and a password")
	}

	if len(r.Artifact.Repository) > maxRepositoryLength || !repositoryPattern.MatchString(r.Artifact.Repository) {
		return request, errors.New("missing or invalid artifact.repository")
	}
	if !digestPattern.MatchString(r.Artifact.Digest) {
		return request, errors.New("missing or invalid artifact.digest: want sha256 and 64 lower-case hex digits")
	}
	switch r.Artifact.MimeType {
	case harbor.MimeTypeOCIImageManifest.String(), harbor.MimeTypeDockerImageManifestV2.String():
	default:
		return request, fmt.Errorf("missing or unsupported artifact.mime_type: %q", r.Artifact.MimeType)
	}

	// Requests from before the field existed want a vulnerability report.
	if len(r.Capabilities) == 0 {
		r.Capabilities = []requestedCapability{{Type: harbor.CapabilityTypeVulnerability}}
	}
	for _, requested := range r.Capabilities {
		capability, err := requested.validate()
		if err != nil {
			return request, err
		}
		if slices.ContainsFunc(request.Capabilities, func(c harbor.Capability) bool { return c.Type == capability.Type }) {
			return request, fmt.Errorf("repeated enabled_capabilities.type: %q", capability.Type)
		}
		request.Capabilities = append(request.Capabilities, capability)
	}
	return request, nil
}

func (c requestedCapability) validate() (harbor.Capability, error) {
	capability := harbor.Capability{Type: c.Type}
	if c.Type != harbor.CapabilityTypeVulnerability {
		return capability, fmt.Errorf("missing or unsupported enabled_capabilities.type: %q", c.Type)
	}

	// The capability has one report type, which is also the default.
	report := harbor.MimeTypeSecurityVulnerabilityReport
	for _, value := range c.ProducesMIMETypes {
		var produced harbor.MIMEType
		// Parse takes the wildcards of an Accept header, which mean nothing here.
		if value == "" || value == "*/*" || produced.Parse(value) != nil || !produced.Equal(report) {
			return capability, fmt.Errorf("unsupported enabled_capabilities.produces_mime_types for %s: %q", c.Type, value)
		}
	}
	capability.ProducesMIMETypes = []harbor.MIMEType{report}
	return capability, nil
}
