package fakesnyk

import (
	"context"
	"encoding/json"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCLI(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		code  int
		valid bool
	}{
		{CLIClean, 0, true},
		{CLIFindings, 1, true},
		{CLIError, 2, true},
		{CLIUnsupported, 3, true},
		{CLICutOff, 0, false},
		{CLIHuge, 0, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			path, err := CLI(t.TempDir(), tc.mode)
			require.NoError(t, err)
			cmd := exec.CommandContext(t.Context(), path, "container", "test")
			out, _ := cmd.Output()
			assert.Equal(t, tc.code, cmd.ProcessState.ExitCode())
			assert.NotEmpty(t, out)
			assert.Equal(t, tc.valid, json.Valid(out))
			if tc.mode == CLIHuge {
				assert.Greater(t, len(out), 100<<20)
			}
		})
	}
}

func TestCLIHangs(t *testing.T) {
	path, err := CLI(t.TempDir(), CLIHang)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	require.Error(t, exec.CommandContext(ctx, path).Run())
	assert.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
}
