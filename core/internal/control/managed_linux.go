//go:build linux

package control

import (
	"os/exec"
	"syscall"
)

// The agent owns its managed processes. A killed agent must not leave orphan
// listeners which would conflict with its durable desired state on restart.
func configureManagedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
