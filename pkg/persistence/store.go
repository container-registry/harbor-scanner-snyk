// Package persistence defines how scan jobs and their reports are stored.
package persistence

import (
	"context"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
)

// Store keeps scan jobs and their reports.
//
// Acknowledge, UpdateStatus and UpdateReport require the lease of the worker
// that owns the job, carried by the context; see WithLease.
type Store interface {
	// Enqueue stores the queued jobs of one scan and adds their deliveries to
	// stream, all of them or none.
	Enqueue(ctx context.Context, stream string, jobs ...QueuedJob) error
	// Acknowledge retires the delivery of a finished or failed job and starts
	// the retention period of its report.
	Acknowledge(ctx context.Context, key job.ScanJobKey, stream, group, deliveryID string) error
	// Get returns the job with its report, or nil if there is no such job.
	Get(ctx context.Context, key job.ScanJobKey) (*job.ScanJob, error)
	// UpdateStatus sets the job status. The first message, if any, becomes the
	// job error.
	UpdateStatus(ctx context.Context, key job.ScanJobKey, newStatus job.ScanJobStatus, messages ...string) error
	UpdateReport(ctx context.Context, key job.ScanJobKey, report harbor.ScanReport) error
}

// QueuedJob is a job with the payload of its delivery. The payload can hold
// registry credentials, so it must not be logged.
type QueuedJob struct {
	Job     job.ScanJob
	Payload []byte
}

type leaseKey struct{}

// Lease proves that a worker owns a job. Key names the lock and Token its holder.
type Lease struct{ Key, Token string }

// WithLease returns a context that carries the lease. The store rejects writes
// from a worker that has lost its lease.
func WithLease(ctx context.Context, key, token string) context.Context {
	return context.WithValue(ctx, leaseKey{}, Lease{Key: key, Token: token})
}

// JobLease returns the lease carried by ctx, or an empty Lease.
func JobLease(ctx context.Context) Lease {
	lease, _ := ctx.Value(leaseKey{}).(Lease)
	return lease
}
