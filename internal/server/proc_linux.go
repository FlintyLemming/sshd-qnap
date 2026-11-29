//go:build linux

package server

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func setUmask() { unix.Umask(0o022) }

func baseCmd(spec procSpec, dir string) *exec.Cmd {
	cmd := &exec.Cmd{Path: spec.Path, Args: spec.Args, Env: spec.Env, Dir: dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:     true,
		Credential: &syscall.Credential{Uid: spec.UID, Gid: spec.GID, Groups: spec.Groups},
	}
	return cmd
}

func startProcess(spec procSpec, ch ssh.Channel) (process, error) {
	if spec.PTY != nil {
		return startPTY(spec, ch)
	}
	return startPlain(spec, ch)
}

// The child changes directory after dropping privileges, so a home the user
// cannot enter makes the start fail; retry from "/" like OpenSSH does.
func withDirFallback[T any](dir string, start func(string) (T, error)) (T, error) {
	v, err := start(dir)
	if err == nil || dir == "/" {
		return v, err
	}
	if v2, err2 := start("/"); err2 == nil {
		return v2, nil
	}
	return v, err
}

func exitFrom(ps *os.ProcessState) exitInfo {
	if ps == nil {
		return exitInfo{code: 255}
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return exitInfo{code: 128 + int(ws.Signal()), signal: strings.TrimPrefix(unix.SignalName(ws.Signal()), "SIG")}
	}
	return exitInfo{code: ps.ExitCode()}
}

func signalByName(name string) (syscall.Signal, bool) {
	switch name {
	case "ABRT", "ALRM", "FPE", "HUP", "ILL", "INT", "KILL", "PIPE", "QUIT", "SEGV", "TERM", "USR1", "USR2":
		s := unix.SignalNum("SIG" + name)
		return s, s != 0
	}
	return 0, false
}

// ---- without a terminal (exec, sftp) ----

type plainProc struct {
	cmd    *exec.Cmd
	outWG  sync.WaitGroup
	exited atomic.Bool
}

func startPlain(spec procSpec, ch ssh.Channel) (process, error) {
	type started struct {
		cmd            *exec.Cmd
		stdin          io.WriteCloser
		stdout, stderr io.ReadCloser
	}
	st, err := withDirFallback(spec.Dir, func(dir string) (*started, error) {
		cmd := baseCmd(spec, dir)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		stderr, err := cmd.StderrPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return &started{cmd, stdin, stdout, stderr}, nil
	})
	if err != nil {
		return nil, err
	}
	p := &plainProc{cmd: st.cmd}
	// Not part of the wait group: a client that never sends EOF must not
	// keep the session open after the command exits.
	go func() {
		_, _ = io.Copy(st.stdin, ch)
		st.stdin.Close()
	}()
	p.outWG.Add(2)
	go func() {
		defer p.outWG.Done()
		_, _ = io.Copy(ch, st.stdout)
	}()
	go func() {
		defer p.outWG.Done()
		_, _ = io.Copy(ch.Stderr(), st.stderr)
	}()
	return p, nil
}

func (p *plainProc) Resize(uint32, uint32) {}

func (p *plainProc) Signal(name string) {
	if sig, ok := signalByName(name); ok && !p.exited.Load() {
		_ = syscall.Kill(-p.cmd.Process.Pid, sig)
	}
}

func (p *plainProc) Hangup() {
	if !p.exited.Load() {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGHUP)
	}
}

func (p *plainProc) Wait() exitInfo {
	// Output must be drained before Wait closes the pipes.
	p.outWG.Wait()
	_ = p.cmd.Wait()
	p.exited.Store(true)
	return exitFrom(p.cmd.ProcessState)
}

// ---- with a terminal (interactive shell, ssh -t) ----

type ptyProc struct {
	cmd     *exec.Cmd
	master  *os.File
	outDone chan struct{}
	exited  atomic.Bool
}

// openPTY allocates a pseudo-terminal. The master is non-blocking so that
// read deadlines work (used to stop draining once the shell has exited).
func openPTY() (master, slave *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		unix.Close(fd)
		return nil, nil, fmt.Errorf("unlockpt: %w", err)
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		unix.Close(fd)
		return nil, nil, fmt.Errorf("ptsname: %w", err)
	}
	name := fmt.Sprintf("/dev/pts/%d", n)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	sfd, err := unix.Open(name, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/ptmx"), os.NewFile(uintptr(sfd), name), nil
}

func setWinsize(f *os.File, cols, rows uint32) {
	if cols == 0 || rows == 0 || cols > 10000 || rows > 10000 {
		return
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(rows), Col: uint16(cols)})
	})
}

func startPTY(spec procSpec, ch ssh.Channel) (process, error) {
	master, slave, err := openPTY()
	if err != nil {
		return nil, err
	}
	defer slave.Close()
	// The terminal belongs to the user, as with OpenSSH.
	if err := slave.Chown(int(spec.UID), int(spec.GID)); err != nil {
		master.Close()
		return nil, err
	}
	_ = slave.Chmod(0o620)
	setWinsize(master, spec.PTY.Cols, spec.PTY.Rows)
	spec.Env = append(spec.Env, "SSH_TTY="+slave.Name())

	cmd, err := withDirFallback(spec.Dir, func(dir string) (*exec.Cmd, error) {
		cmd := baseCmd(spec, dir)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr.Setctty = true
		cmd.SysProcAttr.Ctty = 0 // the child's stdin
		return cmd, cmd.Start()
	})
	if err != nil {
		master.Close()
		return nil, err
	}
	p := &ptyProc{cmd: cmd, master: master, outDone: make(chan struct{})}
	go func() { _, _ = io.Copy(master, ch) }()
	go p.pumpOutput(ch)
	return p, nil
}

func (p *ptyProc) pumpOutput(w io.Writer) {
	defer close(p.outDone)
	buf := make([]byte, 32*1024)
	for {
		if p.exited.Load() {
			// Keep draining while output keeps coming, but stop once the
			// terminal goes quiet: a background job may hold it open.
			_ = p.master.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		}
		n, err := p.master.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !p.exited.Load() {
				continue
			}
			return // EIO: every slave fd is closed
		}
	}
}

func (p *ptyProc) Resize(cols, rows uint32) { setWinsize(p.master, cols, rows) }

func (p *ptyProc) Signal(name string) {
	if sig, ok := signalByName(name); ok && !p.exited.Load() {
		_ = syscall.Kill(-p.cmd.Process.Pid, sig)
	}
}

func (p *ptyProc) Hangup() {
	if !p.exited.Load() {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGHUP)
	}
	p.master.Close()
}

func (p *ptyProc) Wait() exitInfo {
	_ = p.cmd.Wait()
	p.exited.Store(true)
	_ = p.master.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	select {
	case <-p.outDone:
	case <-time.After(30 * time.Second):
	}
	p.master.Close()
	return exitFrom(p.cmd.ProcessState)
}
