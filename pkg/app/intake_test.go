package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	v1 "github.com/container-registry/harbor-scanner-snyk/pkg/http/api/v1"
)

type enqueueFunc func() string

func (f enqueueFunc) Enqueue(context.Context, harbor.ScanRequest) (string, error) { return f(), nil }

func receive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case value := <-c:
		return value
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

func TestIntake_WaitsForAScanThatIsBeingQueued(t *testing.T) {
	var stopping atomic.Bool
	started, finish := make(chan struct{}), make(chan struct{})
	i := &intake{stopping: stopping.Load, Enqueuer: enqueueFunc(func() string {
		close(started) // A second call would panic.
		<-finish
		return "job-1"
	})}
	accepted := make(chan string, 1)
	go func() {
		id, err := i.Enqueue(t.Context(), harbor.ScanRequest{})
		assert.NoError(t, err)
		accepted <- id
	}()
	receive(t, started)
	stopping.Store(true)

	// A Redis server that does not answer must not hold up the stop.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	i.wait(ctx)
	require.Error(t, ctx.Err(), "wait did not wait for the scan")

	close(finish)
	i.wait(t.Context())
	assert.Equal(t, "job-1", receive(t, accepted))
	_, err := i.Enqueue(t.Context(), harbor.ScanRequest{})
	require.ErrorIs(t, err, v1.ErrStopping)
}
