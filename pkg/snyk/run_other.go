//go:build !unix

package snyk

import "os/exec"

// killGroupOnCancel does nothing here: the end of the context kills only cmd.
func killGroupOnCancel(*exec.Cmd) {}
