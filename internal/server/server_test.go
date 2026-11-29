package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FlintyLemming/sshd-qnap/internal/config"
	"github.com/FlintyLemming/sshd-qnap/internal/control"
	"github.com/FlintyLemming/sshd-qnap/internal/paths"
	"github.com/FlintyLemming/sshd-qnap/internal/testutil"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s := New(Options{
		Paths:   paths.Paths{Root: t.TempDir()},
		Users:   testutil.UserDB(t),
		Version: "test",
		Log:     log.New(io.Discard, "", 0),
	})
	hk, _ := testutil.NewKey(t, "")
	s.hostKeys = []ssh.Signer{hk}
	s.cfg = config.Default()
	return s
}

func (s *Server) setUser(name string, u *config.User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := *s.cfg
	cfg.Users = map[string]*config.User{}
	for k, v := range s.cfg.Users {
		cfg.Users[k] = v
	}
	if u == nil {
		delete(cfg.Users, name)
	} else {
		if u.Mode == "" {
			u.Mode = config.ModeShell
		}
		cfg.Users[name] = u
	}
	s.cfg = &cfg
}

// setForwarding swaps in a copy of the config, as reload does; the daemon
// treats a loaded config as immutable and reads it without the lock.
func (s *Server) setForwarding(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := *s.cfg
	cfg.Settings.AllowTCPForwarding = on
	s.cfg = &cfg
}

// dial connects over loopback TCP; net.Pipe would deadlock because both
// SSH ends write their version banner before reading.
func dial(t *testing.T, s *Server, user string, signer ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if nc, err := ln.Accept(); err == nil {
			s.handleConn(nc)
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(c1, ln.Addr().String(), &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		c1.Close()
		return nil, err
	}
	c := ssh.NewClient(cc, chans, reqs)
	t.Cleanup(func() { c.Close() })
	return c, nil
}

func waitConns(t *testing.T, s *Server, n int) []control.ConnInfo {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := s.Status()
		if len(st.Connections) == n {
			return st.Connections
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d connections, have %d", n, len(st.Connections))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAuthRules(t *testing.T) {
	s := newTestServer(t)
	key, line := testutil.NewKey(t, "laptop")
	other, _ := testutil.NewKey(t, "")

	if _, err := dial(t, s, "bob", key); err == nil {
		t.Fatal("user without an entry logged in")
	}
	s.setUser("bob", &config.User{Enabled: false, Keys: []string{line}})
	if _, err := dial(t, s, "bob", key); err == nil {
		t.Fatal("disabled user logged in")
	}
	s.setUser("bob", &config.User{Enabled: true, Keys: []string{line}})
	if _, err := dial(t, s, "bob", other); err == nil {
		t.Fatal("unlisted key accepted")
	}
	if _, err := dial(t, s, "bob", key); err != nil {
		t.Fatalf("valid login refused: %v", err)
	}
	conns := waitConns(t, s, 1)
	if conns[0].User != "bob" || conns[0].KeySource != KeySourceManaged || conns[0].KeyFingerprint != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatalf("connection info: %+v", conns[0])
	}

	// QTS-disabled account and an account that does not exist.
	s.setUser("admin", &config.User{Enabled: true, Keys: []string{line}})
	if _, err := dial(t, s, "admin", key); err == nil {
		t.Fatal("locked account logged in")
	}
	s.setUser("ghost", &config.User{Enabled: true, Keys: []string{line}})
	if _, err := dial(t, s, "ghost", key); err == nil {
		t.Fatal("non-existent account logged in")
	}
}

func TestRevocationClosesSessions(t *testing.T) {
	for name, revoke := range map[string]func(s *Server, line string){
		"disable": func(s *Server, line string) { s.setUser("bob", &config.User{Enabled: false, Keys: []string{line}}) },
		"key":     func(s *Server, line string) { s.setUser("bob", &config.User{Enabled: true, Keys: []string{}}) },
		"remove":  func(s *Server, line string) { s.setUser("bob", nil) },
		"mode": func(s *Server, line string) {
			s.setUser("bob", &config.User{Enabled: true, Mode: config.ModeSFTP, Keys: []string{line}})
		},
		"kick-by-id": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t)
			key, line := testutil.NewKey(t, "")
			s.setUser("bob", &config.User{Enabled: true, Keys: []string{line}})
			c, err := dial(t, s, "bob", key)
			if err != nil {
				t.Fatal(err)
			}
			conns := waitConns(t, s, 1)
			if revoke == nil {
				if err := s.kick(conns[0].ID); err != nil {
					t.Fatal(err)
				}
			} else {
				revoke(s, line)
				s.enforce(s.config())
			}
			done := make(chan error, 1)
			go func() { done <- c.Wait() }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("connection not closed")
			}
			waitConns(t, s, 0)
		})
	}
}

func TestSFTPOnlyRefusesShell(t *testing.T) {
	s := newTestServer(t)
	key, line := testutil.NewKey(t, "")
	s.setUser("bob", &config.User{Enabled: true, Mode: config.ModeSFTP, Keys: []string{line}})
	c, err := dial(t, s, "bob", key)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	err = sess.Run("id")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != 1 {
		t.Fatalf("want exit status 1, got %v", err)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("restricted to SFTP")) {
		t.Fatalf("stderr = %q", stderr.String())
	}
	// No forwarding for SFTP-only users even when enabled globally.
	s.setForwarding(true)
	if _, err := c.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("forwarding allowed for sftp-only user")
	}
}

func TestDirectTCPIP(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	target := echo.Addr().String()

	s := newTestServer(t)
	key, line := testutil.NewKey(t, "")
	s.setUser("bob", &config.User{Enabled: true, Keys: []string{line}})

	c, err := dial(t, s, "bob", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Dial("tcp", target); err == nil {
		t.Fatal("forwarding allowed while disabled")
	}

	s.setForwarding(true)
	c2, err := dial(t, s, "bob", key) // the setting is read at login
	if err != nil {
		t.Fatal(err)
	}
	fc, err := c2.Dial("tcp", target)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	defer fc.Close()
	if _, err := fc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(fc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

func TestControlStatus(t *testing.T) {
	s := newTestServer(t)
	c1, c2 := net.Pipe()
	go s.serveControl(c2)
	_ = json.NewEncoder(c1).Encode(control.Request{Cmd: control.CmdStatus})
	var resp control.Response
	if err := json.NewDecoder(c1).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Status == nil || resp.Status.DesiredListen != net.JoinHostPort("", strconv.Itoa(config.DefaultPort)) || len(resp.Status.HostKeys) != 1 {
		t.Fatalf("status: %+v", resp)
	}
}

func TestPickShell(t *testing.T) {
	if got := pickShell("", "/sbin/nologin"); got != "/bin/sh" {
		t.Errorf("nologin not replaced: %s", got)
	}
	if got := pickShell("/does/not/exist", ""); got != "/bin/sh" {
		t.Errorf("missing override: %s", got)
	}
}
