package persistence

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestJobLease(t *testing.T) {
	assert.Equal(t, Lease{}, JobLease(t.Context()))

	outer := WithLease(t.Context(), "lock", "first")
	inner := WithLease(outer, "lock", "second")
	assert.Equal(t, Lease{Key: "lock", Token: "first"}, JobLease(outer))
	assert.Equal(t, Lease{Key: "lock", Token: "second"}, JobLease(inner))
}
