// Command usersshd is an SSH server for QNAP NAS that lets ordinary
// (non-administrator) NAS accounts log in with public keys, plus the
// CGI back end of its admin page.
//
//	usersshd serve --root DIR        run the SSH daemon
//	usersshd cgi --root DIR          serve one web API request (QTS web server)
//	usersshd sftp-server             SFTP on stdin/stdout (run as the user)
//	usersshd ctl status|reload       query the running daemon
//	usersshd devweb --root DIR ...   local web UI for development
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/pkg/sftp"

	"github.com/FlintyLemming/sshd-qnap/internal/control"
	"github.com/FlintyLemming/sshd-qnap/internal/paths"
	"github.com/FlintyLemming/sshd-qnap/internal/server"
	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
	"github.com/FlintyLemming/sshd-qnap/internal/web"
)

var version = "dev"

func main() {
	// The QTS web server runs api.cgi, which execs "usersshd cgi"; also
	// accept being run directly as a CGI program.
	if len(os.Args) < 2 && os.Getenv("GATEWAY_INTERFACE") != "" {
		os.Args = append(os.Args, "cgi")
	}
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = runServe(args)
	case "cgi":
		err = runCGI(args)
	case "sftp-server":
		err = runSFTP()
	case "ctl":
		err = runCtl(args)
	case "devweb":
		err = runDevWeb(args)
	case "version", "--version", "-v":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "usersshd:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: usersshd serve|cgi|sftp-server|ctl|devweb|version [flags]")
	os.Exit(2)
}

// defaultRoot is the package root when the binary is <root>/bin/usersshd.
func defaultRoot() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Dir(filepath.Dir(exe))
}

func rootFlag(fs *flag.FlagSet) *string {
	return fs.String("root", defaultRoot(), "package root directory")
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	root := rootFlag(fs)
	passwd := fs.String("passwd", "", "passwd file (development)")
	group := fs.String("group", "", "group file (development)")
	shadow := fs.String("shadow", "", "shadow file (development)")
	stderrLog := fs.Bool("log-stderr", false, "log to stderr instead of the log file")
	_ = fs.Parse(args)

	p := paths.Paths{Root: *root}
	if err := os.MkdirAll(p.LogDir(), 0o700); err != nil {
		return err
	}
	var out io.Writer = os.Stderr
	if !*stderrLog {
		rf, err := newRotatingFile(p.LogFile(), 2<<20)
		if err != nil {
			return err
		}
		defer rf.Close()
		out = rf
	}
	logger := log.New(out, "", log.LstdFlags)

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	srv := server.New(server.Options{
		Paths:      p,
		Users:      usersDB(*passwd, *group, *shadow),
		Version:    version,
		Log:        logger,
		SFTPServer: "/usr/libexec/sftp-server",
		SelfExe:    exe,
		EventLog:   qtsEventLog,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigs {
			if sig == syscall.SIGHUP {
				srv.RequestReload()
				continue
			}
			cancel()
			return
		}
	}()
	if err := srv.Run(ctx); err != nil {
		logger.Printf("fatal: %v", err)
		return err
	}
	return nil
}

func usersDB(passwd, group, shadow string) sysuser.DB {
	db := sysuser.System()
	if passwd != "" {
		db.PasswdFile, db.UseCommands = passwd, false
	}
	if group != "" {
		db.GroupFile = group
	}
	if shadow != "" {
		db.ShadowFile = shadow
	}
	return db
}

// qtsEventLog writes to the QTS system event log (Control Panel > System
// Logs) with QTS's own log_tool.
func qtsEventLog(user, ip, msg string) {
	const tool = "/sbin/log_tool"
	if _, err := os.Stat(tool); err != nil {
		return
	}
	go func() {
		_ = exec.Command(tool, "-t", "0", "-u", user, "-p", ip, "-m", ip, "-a", msg).Run()
	}()
}

func newAPI(root string, db sysuser.DB, auth web.Authenticator) *web.API {
	p := paths.Paths{Root: root}
	return &web.API{
		Paths:   p,
		Users:   db,
		Auth:    auth,
		Version: version,
		Control: func(req control.Request) (*control.Response, error) {
			return control.Call(p.ControlSocket(), req)
		},
		Restart: func() error { return restartService(p) },
	}
}

func runCGI(args []string) error {
	fs := flag.NewFlagSet("cgi", flag.ExitOnError)
	root := rootFlag(fs)
	_ = fs.Parse(args)
	return cgi.Serve(newAPI(*root, sysuser.System(), web.NewQTSAuth()))
}

// restartService restarts the daemon through the QTS service script, in a
// new session so it outlives this CGI request.
func restartService(p paths.Paths) error {
	script := p.ServiceScript()
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("找不到服务脚本 %s", script)
	}
	name, args := "/bin/sh", []string{script, "restart"}
	if _, err := os.Stat("/bin/setsid"); err == nil {
		name, args = "/bin/setsid", append([]string{"/bin/sh"}, args...)
	}
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// runSFTP serves SFTP on stdin/stdout. It is the fallback when the system
// has no sftp-server; the daemon starts it with the user's credentials.
func runSFTP() error {
	wd, _ := os.Getwd()
	srv, err := sftp.NewServer(struct {
		io.Reader
		io.WriteCloser
	}{os.Stdin, os.Stdout}, sftp.WithServerWorkingDirectory(wd))
	if err != nil {
		return err
	}
	if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func runCtl(args []string) error {
	fs := flag.NewFlagSet("ctl", flag.ExitOnError)
	root := rootFlag(fs)
	_ = fs.Parse(args)
	cmd := fs.Arg(0)
	if cmd == "" {
		cmd = control.CmdStatus
	}
	resp, err := control.Call(paths.Paths{Root: *root}.ControlSocket(), control.Request{Cmd: cmd})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(resp.Status)
}

// runDevWeb serves the web UI and API without QTS authentication, for
// working on the UI locally. Never use it on a NAS.
func runDevWeb(args []string) error {
	fs := flag.NewFlagSet("devweb", flag.ExitOnError)
	root := fs.String("root", "dev", "package root directory")
	listen := fs.String("listen", "127.0.0.1:8090", "listen address")
	webDir := fs.String("web", "web", "web UI directory")
	passwd := fs.String("passwd", "", "passwd file")
	group := fs.String("group", "", "group file")
	shadow := fs.String("shadow", "", "shadow file")
	_ = fs.Parse(args)

	api := newAPI(*root, usersDB(*passwd, *group, *shadow), web.NoAuth{})
	api.Restart = nil
	mux := http.NewServeMux()
	mux.Handle("/api.cgi", api)
	mux.Handle("/", http.FileServer(http.Dir(*webDir)))
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(os.Stderr, "devweb: http://%s/ (no authentication)\n", *listen)
	return srv.ListenAndServe()
}
