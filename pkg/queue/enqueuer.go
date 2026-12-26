package queue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

// Enqueuer accepts scan requests and queues their jobs.
type Enqueuer struct {
	stream        string
	store         persistence.Store
	encryptionKey [32]byte
}

// NewEnqueuer returns an enqueuer for the queue in the namespace of config. The
// workers need the same encryption key to read the registry authorization.
func NewEnqueuer(config etc.JobQueue, store persistence.Store, encryptionKey [32]byte) *Enqueuer {
	return &Enqueuer{stream: streamName(config.Namespace), store: store, encryptionKey: encryptionKey}
}

// Enqueue queues one job for each report the request asks for and returns the
// scan ID they share. It queues all of them or none. Only after an error of the
// connection to Redis can they be in the queue without an ID for the caller.
func (e *Enqueuer) Enqueue(ctx context.Context, request harbor.ScanRequest) (string, error) {
	id := newID()
	keys, err := jobKeys(id, request.Capabilities)
	if err != nil {
		return "", err
	}

	jobs := make([]persistence.QueuedJob, 0, len(keys))
	for _, key := range keys {
		payload, err := encodeDelivery(e.encryptionKey, key, request)
		if err != nil {
			return "", err
		}
		jobs = append(jobs, persistence.QueuedJob{Job: job.ScanJob{Key: key, Status: job.Queued}, Payload: payload})
	}
	// This stores the jobs and their deliveries before Harbor gets the ID.
	if err := e.store.Enqueue(ctx, e.stream, jobs...); err != nil {
		return "", err
	}
	return id, nil
}

// jobKeys returns the key of each report the capabilities ask for. A capability
// without a report is an error, because Harbor would wait for it in vain.
func jobKeys(id string, capabilities []harbor.Capability) ([]job.ScanJobKey, error) {
	if len(capabilities) == 0 {
		return nil, errors.New("no capabilities provided")
	}

	var keys []job.ScanJobKey
	for _, capability := range capabilities {
		if capability.Type != harbor.CapabilityTypeVulnerability || len(capability.ProducesMIMETypes) == 0 {
			return nil, fmt.Errorf("capability %q asks for no report", capability.Type)
		}
		for _, mimeType := range capability.ProducesMIMETypes {
			keys = append(keys, job.ScanJobKey{ID: id, MIMEType: mimeType})
		}
	}
	return keys, nil
}

// newID returns a random identifier of 24 hexadecimal digits.
func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // Never returns an error.
	return hex.EncodeToString(b)
}

func streamName(namespace string) string {
	return namespace + ":stream:v1:scan_artifact"
}
