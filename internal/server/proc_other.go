//go:build !linux

package server

import (
	"errors"

	"golang.org/x/crypto/ssh"
)

// Sessions need Linux credentials and terminals. Other platforms build only
// so the daemon and web UI can be developed locally.

func setUmask() {}

func startProcess(procSpec, ssh.Channel) (process, error) {
	return nil, errors.New("sessions are only supported on Linux")
}
