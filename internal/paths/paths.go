// Package paths lays out the package's files under the QPKG install root.
//
//	<root>/bin/usersshd            the single binary (daemon, CGI, sftp-server)
//	<root>/UserSSHD.sh             QTS service script
//	<root>/web/                    web UI, symlinked into /home/httpd/cgi-bin/qpkg
//	<root>/data/config.json        settings, users and their public keys
//	<root>/data/hostkeys/          generated SSH host keys
//	<root>/data/run/               pid file and the daemon control socket
//	<root>/data/logs/              daemon log
//
// Everything under data/ is created at run time and is not part of the
// package payload, so upgrades keep it.
package paths

import "path/filepath"

// Paths resolves file locations relative to the package root.
type Paths struct {
	Root string
}

func (p Paths) Data() string          { return filepath.Join(p.Root, "data") }
func (p Paths) Config() string        { return filepath.Join(p.Data(), "config.json") }
func (p Paths) HostKeyDir() string    { return filepath.Join(p.Data(), "hostkeys") }
func (p Paths) RunDir() string        { return filepath.Join(p.Data(), "run") }
func (p Paths) ControlSocket() string { return filepath.Join(p.RunDir(), "control.sock") }
func (p Paths) PIDFile() string       { return filepath.Join(p.RunDir(), "usersshd.pid") }
func (p Paths) LogDir() string        { return filepath.Join(p.Data(), "logs") }
func (p Paths) LogFile() string       { return filepath.Join(p.LogDir(), "usersshd.log") }
func (p Paths) ServiceScript() string { return filepath.Join(p.Root, "UserSSHD.sh") }
func (p Paths) Binary() string        { return filepath.Join(p.Root, "bin", "usersshd") }
