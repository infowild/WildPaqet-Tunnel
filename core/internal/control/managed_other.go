//go:build !linux

package control

import "os/exec"

func configureManagedProcess(cmd *exec.Cmd) {}
