package extract

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// Run executes a package manager and returns its stdout. A missing tool, a
// failure or a hang (60s timeout) yields (nil, false): never a scan error.
func Run(ctx context.Context, name string, args ...string) ([]byte, bool) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	hideWindow(cmd)
	b, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}), true
}
