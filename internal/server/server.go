// Package server is the SSH daemon: it authenticates NAS accounts by public
// key against the access list in config.json and runs their sessions with
// the account's own uid, gids, home and shell.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FlintyLemming/sshd-qnap/internal/config"
	"github.com/FlintyLemming/sshd-qnap/internal/control"
	"github.com/FlintyLemming/sshd-qnap/internal/paths"
	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
)

const (
	handshakeTimeout = 60 * time.Second
	maxHandshakes    = 32 // concurrent unauthenticated connections
	maxAuthTries     = 6
	pollInterval     = 2 * time.Second

	// Where the key that authenticated a connection came from.
	KeySourceManaged  = "managed"   // managed in the web UI
	KeySourceUserFile = "user_file" // ~/.ssh/authorized_keys
)

var errDenied = errors.New("permission denied")

// Options configure a Server.
type Options struct {
	Paths   paths.Paths
	Users   sysuser.DB
	Version string
	Log     *log.Logger
	// SFTPServer is an external sftp-server binary to prefer (QTS ships
	// OpenSSH's at /usr/libexec/sftp-server). If it is missing, SelfExe is
	// run with the "sftp-server" subcommand instead.
	SFTPServer string
	SelfExe    string
	// EventLog, if set, records logins in the QTS system log.
	EventLog func(user, ip, msg string)
}

// Server is the daemon state.
type Server struct {
	opt      Options
	log      *log.Logger
	started  time.Time
	hostKeys []ssh.Signer
	reloadCh chan chan struct{}

	handshakes chan struct{}

	mu        sync.Mutex
	cfg       *config.Config
	cfgStamp  fileStamp
	cfgErr    string
	ln        net.Listener
	lnAddr    string
	lnErr     string
	lastLnErr string
	conns     map[uint64]*conn
	nextID    uint64
}

type fileStamp struct {
	mod  time.Time
	size int64
	ok   bool
}

// conn is an authenticated SSH connection.
type conn struct {
	id        uint64
	user      string
	mode      string
	remote    string
	client    string
	started   time.Time
	keySource string
	keyFP     string
	sc        *ssh.ServerConn

	mu       sync.Mutex
	channels map[uint64]string
	nextCh   uint64
}

// addChannel records an open channel for the status page and returns its
// ID and a function that removes it.
func (c *conn) addChannel(desc string) (uint64, func()) {
	c.mu.Lock()
	c.nextCh++
	id := c.nextCh
	c.channels[id] = desc
	c.mu.Unlock()
	return id, func() {
		c.mu.Lock()
		delete(c.channels, id)
		c.mu.Unlock()
	}
}

func (c *conn) setChannel(id uint64, desc string) {
	c.mu.Lock()
	if _, ok := c.channels[id]; ok {
		c.channels[id] = desc
	}
	c.mu.Unlock()
}

// New creates a Server; call Run to start it.
func New(opt Options) *Server {
	if opt.Log == nil {
		opt.Log = log.New(os.Stderr, "", log.LstdFlags)
	}
	return &Server{
		opt:        opt,
		log:        opt.Log,
		reloadCh:   make(chan chan struct{}),
		handshakes: make(chan struct{}, maxHandshakes),
		conns:      map[uint64]*conn{},
	}
}

// RequestReload asks the main loop to re-read the configuration (SIGHUP).
func (s *Server) RequestReload() {
	go func() {
		done := make(chan struct{})
		s.reloadCh <- done
	}()
}

// Run serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	s.started = time.Now()
	setUmask()
	for _, d := range []string{s.opt.Paths.Data(), s.opt.Paths.RunDir(), s.opt.Paths.HostKeyDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	keys, err := loadOrCreateHostKeys(s.opt.Paths.HostKeyDir(), s.log)
	if err != nil {
		return fmt.Errorf("host keys: %w", err)
	}
	s.hostKeys = keys

	s.reload(true)

	ctrl, err := s.listenControl()
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer ctrl.Close()
	defer os.Remove(s.opt.Paths.ControlSocket())

	if err := os.WriteFile(s.opt.Paths.PIDFile(), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		return err
	}
	defer os.Remove(s.opt.Paths.PIDFile())

	s.log.Printf("usersshd %s started (pid %d)", s.opt.Version, os.Getpid())
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			s.shutdown()
			return nil
		case done := <-s.reloadCh:
			s.reload(true)
			close(done)
		case <-tick.C:
			s.reload(false)
		}
	}
}

func (s *Server) shutdown() {
	s.mu.Lock()
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
	}
	conns := make([]*conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.sc.Close()
	}
	s.log.Printf("usersshd stopped")
}

func statFile(p string) fileStamp {
	fi, err := os.Stat(p)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{mod: fi.ModTime(), size: fi.Size(), ok: true}
}

// reload re-reads config.json if it changed (or always if force), applies
// the listen address, and drops connections that are no longer allowed.
// A broken file keeps the previous configuration in force.
func (s *Server) reload(force bool) {
	p := s.opt.Paths.Config()
	st := statFile(p)
	s.mu.Lock()
	unchanged := s.cfg != nil && st == s.cfgStamp
	s.mu.Unlock()
	if unchanged && !force {
		s.applyListener() // retries a failed bind
		return
	}
	cfg, err := config.Load(p)
	if err == nil {
		err = cfg.Validate()
	}
	s.mu.Lock()
	s.cfgStamp = st
	if err != nil {
		msg := err.Error()
		if s.cfgErr != msg {
			s.log.Printf("config: %v (keeping previous settings)", err)
		}
		s.cfgErr = msg
		if s.cfg == nil {
			s.cfg = config.Default()
			s.cfg.Users = map[string]*config.User{}
		}
	} else {
		if s.cfg != nil {
			s.log.Printf("config reloaded")
		}
		s.cfg = cfg
		s.cfgErr = ""
	}
	cfg = s.cfg
	s.mu.Unlock()
	s.applyListener()
	s.enforce(cfg)
}

func (s *Server) config() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func listenAddr(st config.Settings) string {
	return net.JoinHostPort(st.ListenAddress, strconv.Itoa(st.Port))
}

// applyListener (re)binds when the configured address changed. If the new
// address cannot be bound the old listener keeps serving, so a typo in the
// port does not lock everybody out.
func (s *Server) applyListener() {
	s.mu.Lock()
	want := listenAddr(s.cfg.Settings)
	if s.ln != nil && s.lnAddr == want {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	ln, err := net.Listen("tcp", want)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.lnErr = err.Error()
		if s.lastLnErr != s.lnErr {
			s.log.Printf("listen %s: %v", want, err)
			s.lastLnErr = s.lnErr
		}
		return
	}
	old := s.ln
	s.ln, s.lnAddr, s.lnErr, s.lastLnErr = ln, want, "", ""
	if old != nil {
		old.Close()
	}
	s.log.Printf("listening on %s", ln.Addr())
	go s.acceptLoop(ln)
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.handleConn(nc)
	}
}

// authorize decides whether key may log in as name and reports where the
// key was found.
func (s *Server) authorize(name string, key ssh.PublicKey) (string, error) {
	cfg := s.config()
	uc := cfg.Users[name]
	if uc == nil || !uc.Enabled {
		return "", errDenied
	}
	u, err := s.opt.Users.Lookup(name)
	if err != nil {
		return "", errDenied
	}
	if s.opt.Users.Locked(name) {
		return "", errDenied
	}
	want := key.Marshal()
	for _, line := range uc.Keys {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil && bytes.Equal(pk.Marshal(), want) {
			return KeySourceManaged, nil
		}
	}
	if cfg.Settings.AllowUserAuthorizedKeys && userFileHasKey(u, key) {
		return KeySourceUserFile, nil
	}
	return "", errDenied
}

func (s *Server) sshConfig(attempted *string) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		MaxAuthTries:  maxAuthTries,
		ServerVersion: "SSH-2.0-UserSSHD_" + s.opt.Version,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			*attempted = meta.User()
			src, err := s.authorize(meta.User(), key)
			if err != nil {
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{
				"key-source": src,
				"key-fp":     ssh.FingerprintSHA256(key),
			}}, nil
		},
	}
	for _, k := range s.hostKeys {
		cfg.AddHostKey(k)
	}
	return cfg
}

// loginUser is everything needed to run processes for an account.
type loginUser struct {
	sysuser.User
	Groups     []uint32
	Mode       string
	Shell      string
	Forwarding bool
}

func (s *Server) resolveLogin(name string) (*loginUser, error) {
	cfg := s.config()
	uc := cfg.Users[name]
	if uc == nil || !uc.Enabled {
		return nil, errDenied
	}
	u, err := s.opt.Users.Lookup(name)
	if err != nil {
		return nil, err
	}
	return &loginUser{
		User:       *u,
		Groups:     s.opt.Users.GroupIDs(u),
		Mode:       uc.Mode,
		Shell:      pickShell(uc.Shell, u.Shell),
		Forwarding: cfg.Settings.AllowTCPForwarding && uc.Mode == config.ModeShell,
	}, nil
}

func (s *Server) handleConn(nc net.Conn) {
	select {
	case s.handshakes <- struct{}{}:
	default:
		nc.Close() // too many connections still authenticating
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			<-s.handshakes
		}
	}
	defer release()

	remote := nc.RemoteAddr().String()
	_ = nc.SetDeadline(time.Now().Add(handshakeTimeout))
	var attempted string
	sc, chans, reqs, err := ssh.NewServerConn(nc, s.sshConfig(&attempted))
	if err != nil {
		if attempted != "" {
			s.log.Printf("auth failed: user=%q from=%s", attempted, remote)
		}
		nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	release()

	lu, err := s.resolveLogin(sc.User())
	if err != nil {
		s.log.Printf("login aborted: user=%q from=%s: %v", sc.User(), remote, err)
		sc.Close()
		return
	}
	c := &conn{
		user:      sc.User(),
		mode:      lu.Mode,
		remote:    remote,
		client:    string(sc.ClientVersion()),
		started:   time.Now(),
		keySource: sc.Permissions.Extensions["key-source"],
		keyFP:     sc.Permissions.Extensions["key-fp"],
		sc:        sc,
		channels:  map[uint64]string{},
	}
	s.mu.Lock()
	s.nextID++
	c.id = s.nextID
	s.conns[c.id] = c
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c.id)
		s.mu.Unlock()
		s.log.Printf("logout: user=%s from=%s conn=%d duration=%s", c.user, remote, c.id, time.Since(c.started).Round(time.Second))
	}()

	src := "web UI key"
	if c.keySource == KeySourceUserFile {
		src = "~/.ssh/authorized_keys"
	}
	s.log.Printf("login: user=%s from=%s conn=%d key=%s (%s) client=%q", c.user, remote, c.id, c.keyFP, src, c.client)
	if s.opt.EventLog != nil && s.config().Settings.QTSEventLog {
		host, _, _ := net.SplitHostPort(remote)
		s.opt.EventLog(c.user, host, fmt.Sprintf("[User SSHD] %s logged in via SSH from %s (key %s).", c.user, host, c.keyFP))
	}

	go ssh.DiscardRequests(reqs) // refuses tcpip-forward and the like
	for nch := range chans {
		switch nch.ChannelType() {
		case "session":
			go s.handleSession(c, lu, nch)
		case "direct-tcpip":
			if lu.Forwarding {
				go s.handleDirectTCPIP(c, nch)
			} else {
				_ = nch.Reject(ssh.Prohibited, "port forwarding is disabled")
			}
		default:
			_ = nch.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

// enforce closes connections whose access was revoked: the user was
// disabled or removed, the key that was used was deleted, user key files
// were turned off, or the access mode changed.
func (s *Server) enforce(cfg *config.Config) {
	s.mu.Lock()
	conns := make([]*conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		reason := ""
		uc := cfg.Users[c.user]
		switch {
		case uc == nil || !uc.Enabled:
			reason = "SSH access disabled"
		case uc.Mode != c.mode:
			reason = "access mode changed"
		case c.keySource == KeySourceManaged && !hasFingerprint(uc.Keys, c.keyFP):
			reason = "key removed"
		case c.keySource == KeySourceUserFile && !cfg.Settings.AllowUserAuthorizedKeys:
			reason = "user key files disabled"
		}
		if reason != "" {
			s.log.Printf("disconnect: user=%s conn=%d: %s", c.user, c.id, reason)
			c.sc.Close()
		}
	}
}

func hasFingerprint(lines []string, fp string) bool {
	for _, line := range lines {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil && ssh.FingerprintSHA256(pk) == fp {
			return true
		}
	}
	return false
}

// Status reports the daemon state.
func (s *Server) Status() *control.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &control.Status{
		PID:           os.Getpid(),
		Version:       s.opt.Version,
		Started:       s.started,
		DesiredListen: listenAddr(s.cfg.Settings),
		ListenError:   s.lnErr,
		ConfigError:   s.cfgErr,
		HostKeys:      []control.HostKey{},
		Connections:   []control.ConnInfo{},
	}
	if s.ln != nil {
		st.Listen = s.ln.Addr().String()
	}
	for _, k := range s.hostKeys {
		st.HostKeys = append(st.HostKeys, control.HostKey{Type: k.PublicKey().Type(), Fingerprint: ssh.FingerprintSHA256(k.PublicKey())})
	}
	for _, c := range s.conns {
		c.mu.Lock()
		chs := make([]string, 0, len(c.channels))
		ids := make([]uint64, 0, len(c.channels))
		for id := range c.channels {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			chs = append(chs, c.channels[id])
		}
		c.mu.Unlock()
		st.Connections = append(st.Connections, control.ConnInfo{
			ID: c.id, User: c.user, Remote: c.remote, Client: c.client, Started: c.started,
			KeySource: c.keySource, KeyFingerprint: c.keyFP, Channels: chs,
		})
	}
	sort.Slice(st.Connections, func(i, j int) bool { return st.Connections[i].ID < st.Connections[j].ID })
	return st
}

func (s *Server) kick(id uint64) error {
	s.mu.Lock()
	c := s.conns[id]
	s.mu.Unlock()
	if c == nil {
		return fmt.Errorf("连接不存在或已断开")
	}
	s.log.Printf("disconnect: user=%s conn=%d: closed by administrator", c.user, c.id)
	return c.sc.Close()
}

func (s *Server) listenControl() (net.Listener, error) {
	sock := s.opt.Paths.ControlSocket()
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveControl(c)
		}
	}()
	return ln, nil
}

func (s *Server) serveControl(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var req control.Request
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		return
	}
	resp := control.Response{OK: true}
	switch req.Cmd {
	case control.CmdStatus:
	case control.CmdReload:
		done := make(chan struct{})
		s.reloadCh <- done
		<-done
	case control.CmdKick:
		if err := s.kick(req.ID); err != nil {
			resp = control.Response{Error: err.Error()}
		}
	default:
		resp = control.Response{Error: "unknown command"}
	}
	resp.Status = s.Status()
	_ = json.NewEncoder(c).Encode(resp)
}
