// Package app assembles the parts of the adapter and runs them.
package app

import (
	"context"
	"sync"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	v1 "github.com/container-registry/harbor-scanner-snyk/pkg/http/api/v1"
)

// intake puts scans into the queue until the adapter stops. The check for the
// stop and the write to the queue are one step for wait, so no scan gets into the
// queue after wait has returned.
type intake struct {
	v1.Enqueuer
	stopping func() bool
	// writing is held for reading during a write to the queue.
	writing sync.RWMutex
}

// Enqueue implements v1.Enqueuer.
func (i *intake) Enqueue(ctx context.Context, request harbor.ScanRequest) (string, error) {
	i.writing.RLock()
	defer i.writing.RUnlock()
	if i.stopping() {
		return "", v1.ErrStopping
	}
	return i.Enqueuer.Enqueue(ctx, request)
}

// wait returns when no write to the queue is running, or when ctx is done. Call it
// once the adapter is stopping.
func (i *intake) wait(ctx context.Context) {
	idle := make(chan struct{})
	go func() {
		i.writing.Lock()
		defer i.writing.Unlock()
		close(idle)
	}()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}
