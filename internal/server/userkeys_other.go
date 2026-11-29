//go:build !unix

package server

import (
	"golang.org/x/crypto/ssh"

	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
)

func userFileHasKey(*sysuser.User, ssh.PublicKey) bool { return false }
