package server

import (
	"fmt"
	"net"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FlintyLemming/sshd-qnap/internal/config"
)

// defaultPath covers QTS system tools and Entware (/opt).
const defaultPath = "/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:/opt/bin:/opt/sbin"

// ptyRequest is the "pty-req" payload (RFC 4254 6.2).
type ptyRequest struct {
	Term     string
	Cols     uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type windowChange struct {
	Cols     uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
}

// procSpec describes a process to start for a session.
type procSpec struct {
	Path   string
	Args   []string
	Env    []string
	Dir    string
	UID    uint32
	GID    uint32
	Groups []uint32
	PTY    *ptyRequest
}

// exitInfo is how a session process ended.
type exitInfo struct {
	code   int
	signal string // without the SIG prefix, if killed by a signal
}

// process is a running session process (see proc_linux.go).
type process interface {
	Resize(cols, rows uint32)
	Signal(name string)
	Hangup()
	Wait() exitInfo
}

// acceptedEnv lists the client variables passed through, like
// "AcceptEnv LANG LC_*" in OpenSSH.
func acceptedEnv(name string) bool {
	switch name {
	case "LANG", "LANGUAGE", "TZ", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION":
		return true
	}
	return strings.HasPrefix(name, "LC_") && len(name) < 32
}

// pickShell returns the first usable login shell: the admin override, the
// account's passwd shell, or /bin/sh. nologin/false are skipped because the
// administrator enabled SSH for this account on purpose.
func pickShell(override, sys string) string {
	for _, c := range []string{override, sys, "/bin/sh"} {
		if c == "" {
			continue
		}
		if b := path.Base(c); b == "nologin" || b == "false" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return c
		}
	}
	return "/bin/sh"
}

func workDir(home string) string {
	if fi, err := os.Stat(home); err == nil && fi.IsDir() {
		return home
	}
	return "/"
}

type session struct {
	srv     *Server
	c       *conn
	lu      *loginUser
	ch      ssh.Channel
	pty     *ptyRequest
	env     []string
	proc    process
	started bool // a shell/exec/subsystem request was accepted
	done    chan exitInfo
	chanID  func(string)
}

func (s *Server) handleSession(c *conn, lu *loginUser, nch ssh.NewChannel) {
	ch, reqs, err := nch.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	chID, remove := c.addChannel("session")
	defer remove()

	ss := &session{
		srv:    s,
		c:      c,
		lu:     lu,
		ch:     ch,
		done:   make(chan exitInfo, 1),
		chanID: func(desc string) { c.setChannel(chID, desc) },
	}
	for {
		select {
		case req, ok := <-reqs:
			if !ok {
				if ss.proc != nil {
					ss.proc.Hangup()
				}
				return
			}
			ok = ss.handleRequest(req)
			if req.WantReply {
				_ = req.Reply(ok, nil)
			}
		case ei := <-ss.done:
			ss.sendExit(ei)
			return
		}
	}
}

func (ss *session) handleRequest(req *ssh.Request) bool {
	switch req.Type {
	case "pty-req":
		var p ptyRequest
		if ss.started || ssh.Unmarshal(req.Payload, &p) != nil {
			return false
		}
		ss.pty = &p
		return true
	case "env":
		var kv struct{ Name, Value string }
		if ssh.Unmarshal(req.Payload, &kv) != nil || !acceptedEnv(kv.Name) || len(kv.Value) > 1024 || len(ss.env) >= 32 {
			return false
		}
		ss.env = append(ss.env, kv.Name+"="+kv.Value)
		return true
	case "window-change":
		var wc windowChange
		if ssh.Unmarshal(req.Payload, &wc) != nil {
			return false
		}
		if ss.pty != nil {
			ss.pty.Cols, ss.pty.Rows = wc.Cols, wc.Rows
		}
		if ss.proc != nil {
			ss.proc.Resize(wc.Cols, wc.Rows)
		}
		return true
	case "signal":
		var sig struct{ Signal string }
		if ss.proc == nil || ssh.Unmarshal(req.Payload, &sig) != nil {
			return false
		}
		ss.proc.Signal(sig.Signal)
		return true
	case "shell":
		if ss.started {
			return false
		}
		if ss.lu.Mode == config.ModeSFTP {
			return ss.refuse("This account is restricted to SFTP.\r\n")
		}
		return ss.start("shell", "")
	case "exec":
		var cmd struct{ Command string }
		if ss.started || ssh.Unmarshal(req.Payload, &cmd) != nil {
			return false
		}
		if ss.lu.Mode == config.ModeSFTP {
			return ss.refuse("This account is restricted to SFTP.\r\n")
		}
		return ss.start("exec", cmd.Command)
	case "subsystem":
		var sub struct{ Name string }
		if ss.started || ssh.Unmarshal(req.Payload, &sub) != nil || sub.Name != "sftp" {
			return false
		}
		return ss.start("sftp", "")
	}
	// auth-agent-req@openssh.com, x11-req, break, ...: not supported.
	return false
}

// refuse accepts the request, explains on stderr and exits with status 1,
// which is friendlier than a bare "request failed".
func (ss *session) refuse(msg string) bool {
	ss.started = true
	_, _ = ss.ch.Stderr().Write([]byte(msg))
	ss.done <- exitInfo{code: 1}
	return true
}

func (ss *session) environ() []string {
	lu := ss.lu
	env := []string{
		"HOME=" + lu.Home,
		"USER=" + lu.Name,
		"LOGNAME=" + lu.Name,
		"SHELL=" + lu.Shell,
		"PATH=" + defaultPath,
	}
	rhost, rport, _ := net.SplitHostPort(ss.c.remote)
	lhost, lport, _ := net.SplitHostPort(ss.c.sc.LocalAddr().String())
	env = append(env,
		fmt.Sprintf("SSH_CLIENT=%s %s %s", rhost, rport, lport),
		fmt.Sprintf("SSH_CONNECTION=%s %s %s %s", rhost, rport, lhost, lport),
	)
	if ss.pty != nil {
		term := ss.pty.Term
		if term == "" {
			term = "xterm"
		}
		env = append(env, "TERM="+term)
	}
	return append(env, ss.env...)
}

func (ss *session) start(kind, command string) bool {
	lu := ss.lu
	spec := procSpec{
		Env:    ss.environ(),
		Dir:    workDir(lu.Home),
		UID:    lu.UID,
		GID:    lu.GID,
		Groups: lu.Groups,
		PTY:    ss.pty,
	}
	shellName := path.Base(lu.Shell)
	desc := kind
	switch kind {
	case "shell":
		spec.Path = lu.Shell
		spec.Args = []string{"-" + shellName} // login shell: reads /etc/profile
	case "exec":
		spec.Path = lu.Shell
		spec.Args = []string{shellName, "-c", command}
		desc = "exec: " + truncate(command, 60)
	case "sftp":
		spec.PTY = nil
		spec.Path, spec.Args = ss.srv.sftpCommand()
	}
	proc, err := startProcess(spec, ss.ch)
	if err != nil {
		ss.srv.log.Printf("session: user=%s conn=%d %s failed: %v", lu.Name, ss.c.id, kind, err)
		return false
	}
	ss.proc = proc
	ss.started = true
	ss.chanID(desc)
	go func() { ss.done <- proc.Wait() }()
	return true
}

func (s *Server) sftpCommand() (string, []string) {
	if p := s.opt.SFTPServer; p != "" {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, []string{"sftp-server"}
		}
	}
	return s.opt.SelfExe, []string{"usersshd", "sftp-server"}
}

func (ss *session) sendExit(ei exitInfo) {
	_ = ss.ch.CloseWrite()
	if ei.signal != "" {
		_, _ = ss.ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Signal     string
			CoreDumped bool
			Message    string
			Lang       string
		}{ei.signal, false, "", ""}))
	} else {
		_, _ = ss.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(ei.code)}))
	}
	// Give the peer a moment to read the status before the close.
	time.Sleep(10 * time.Millisecond)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
