// Package queue delivers scan jobs to workers through a Redis stream.
package queue

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/registry"
	"github.com/container-registry/harbor-scanner-snyk/pkg/secret"
)

// delivery is the payload of a stream entry.
type delivery struct {
	Key job.ScanJobKey `json:"key"`
	// Request has no registry authorization; see SealedAuthorization.
	Request *harbor.ScanRequest `json:"request"`
	// SealedAuthorization is the registry authorization, encrypted for this scan
	// and image; see additionalData.
	SealedAuthorization []byte `json:"sealed_authorization"`
}

// encodeDelivery returns the payload for one job of a scan request.
func encodeDelivery(encryptionKey [32]byte, key job.ScanJobKey, request harbor.ScanRequest) ([]byte, error) {
	data, err := additionalData(key.ID, request)
	if err != nil {
		return nil, err
	}
	sealed, err := secret.Seal(encryptionKey, []byte(request.Registry.Authorization), data)
	if err != nil {
		return nil, fmt.Errorf("encrypting registry authorization: %w", err)
	}
	// The request is a copy, so this does not change the one of the caller.
	request.Registry.Authorization = ""

	payload, err := json.Marshal(delivery{Key: key, Request: &request, SealedAuthorization: sealed})
	if err != nil {
		return nil, fmt.Errorf("encoding scan request: %w", err)
	}
	return payload, nil
}

// errUndecodable carries no detail, because a JSON error can quote the payload.
var errUndecodable = errors.New("undecodable payload")

func decodeDelivery(payload string) (*delivery, error) {
	var d delivery
	if err := json.Unmarshal([]byte(payload), &d); err != nil || d.Request == nil {
		return nil, errUndecodable
	}
	return &d, nil
}

// openRequest returns the scan request with its registry authorization. It fails
// if the payload names another scan or image than the one it was made for. The
// result must not be logged.
func (d *delivery) openRequest(encryptionKey [32]byte) (harbor.ScanRequest, error) {
	data, err := additionalData(d.Key.ID, *d.Request)
	if err != nil {
		return harbor.ScanRequest{}, secret.ErrOpen
	}
	authorization, err := secret.Open(encryptionKey, d.SealedAuthorization, data)
	if err != nil {
		return harbor.ScanRequest{}, err
	}
	request := *d.Request
	request.Registry.Authorization = string(authorization)
	return request, nil
}

// additionalData binds the authorization to the scan and to the image that it is
// for. Without this, a changed registry URL in Redis would send the
// authorization to another host. The length before each field keeps two
// different lists of fields from having the same form.
func additionalData(scanID string, request harbor.ScanRequest) ([]byte, error) {
	registryURL, err := registry.NormalizeURL(request.Registry.URL)
	if err != nil {
		return nil, err
	}
	var data []byte
	for _, field := range []string{scanID, registryURL, request.Artifact.Repository, request.Artifact.Digest} {
		data = fmt.Appendf(data, "%d:%s", len(field), field)
	}
	return data, nil
}
