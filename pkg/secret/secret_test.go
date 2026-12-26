package secret

import (
	"bytes"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nonceSize = 12
	tagSize   = 16
)

var (
	key       = [32]byte{1, 2, 3}
	plaintext = []byte("Basic cm9ib3Q6czNjcmV0")
	scanID    = []byte("b3c1f0a2")
)

func seal(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	sealed, err := Seal(key, plaintext, scanID)
	require.NoError(t, err)
	return sealed
}

func TestSealAndOpen(t *testing.T) {
	for _, value := range [][]byte{plaintext, nil, bytes.Repeat([]byte("a"), 1<<16)} {
		sealed := seal(t, value)
		assert.Len(t, sealed, nonceSize+len(value)+tagSize)

		opened, err := Open(key, sealed, scanID)
		require.NoError(t, err)
		assert.True(t, bytes.Equal(value, opened))
	}
}

func TestSeal_HidesThePlaintext(t *testing.T) {
	first, second := seal(t, plaintext), seal(t, plaintext)

	assert.NotContains(t, string(first), string(plaintext))
	assert.NotEqual(t, first[:nonceSize], second[:nonceSize], "the nonce must not repeat")
	assert.NotEqual(t, first[nonceSize:], second[nonceSize:])
}

func TestSeal_RejectsTheZeroKey(t *testing.T) {
	sealed, err := Seal([32]byte{}, plaintext, scanID)
	require.ErrorIs(t, err, errNoKey)
	assert.Nil(t, sealed)
}

func TestOpen_RejectsWrongInput(t *testing.T) {
	sealed := seal(t, plaintext)
	wrongKey := key
	wrongKey[31] ^= 1

	tests := map[string]struct {
		key            [32]byte
		sealed         []byte
		additionalData []byte
	}{
		"wrong key":               {wrongKey, sealed, scanID},
		"zero key":                {[32]byte{}, sealed, scanID},
		"wrong additional data":   {key, sealed, []byte("b3c1f0a3")},
		"missing additional data": {key, sealed, nil},
		"plaintext":               {key, plaintext, scanID},
		"extra byte":              {key, append(slices.Clone(sealed), 0), scanID},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			opened, err := Open(tt.key, tt.sealed, tt.additionalData)
			assert.Equal(t, ErrOpen, err)
			assert.Nil(t, opened)
		})
	}
}

func TestOpen_RejectsEveryChangeOfTheSealedValue(t *testing.T) {
	sealed := seal(t, plaintext)
	for i := range sealed {
		_, err := Open(key, sealed[:i], scanID)
		require.Equal(t, ErrOpen, err, "truncated to %d bytes", i)

		modified := slices.Clone(sealed)
		modified[i] ^= 1
		_, err = Open(key, modified, scanID)
		require.Equal(t, ErrOpen, err, "modified byte %d", i)
	}
}
