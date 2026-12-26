// Package job models scan jobs and the keys that identify them.
package job

import (
	"fmt"
	"time"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
)

// ScanJobStatus is the state of a scan job. It is stored as a number, so the
// order of the constants must not change.
type ScanJobStatus int

const (
	Queued ScanJobStatus = iota
	Pending
	Finished
	Failed
)

func (s ScanJobStatus) String() string {
	switch s {
	case Queued:
		return "Queued"
	case Pending:
		return "Pending"
	case Finished:
		return "Finished"
	case Failed:
		return "Failed"
	default:
		return "Unknown"
	}
}

// ScanJobKey uniquely identifies a scan job. One scan request has one ID and a
// job for each report it asks for.
type ScanJobKey struct {
	ID       string          `json:"id"`
	MIMEType harbor.MIMEType `json:"mime_type"`
}

func (k ScanJobKey) String() string {
	return fmt.Sprintf("%s:%s", k.ID, k.MIMEType)
}

// ScanJob is the stored state of one scan and, once finished, its report.
type ScanJob struct {
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Attempts   int       `json:"attempts,omitempty"`
	// Interrupted counts the attempts that ended without a result and were
	// followed by another one.
	Interrupted int               `json:"interrupted,omitempty"`
	Key         ScanJobKey        `json:"key"`
	Status      ScanJobStatus     `json:"status"`
	Error       string            `json:"error"`
	Report      harbor.ScanReport `json:"report"`
}

// ID returns the string form of the job key.
func (j ScanJob) ID() string {
	return j.Key.String()
}
