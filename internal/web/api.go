// Package web is the JSON API behind the admin page. On QTS it runs as a
// CGI program (as root, under the QTS web server) for every request; only
// QTS administrators are let through.
package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/FlintyLemming/sshd-qnap/internal/config"
	"github.com/FlintyLemming/sshd-qnap/internal/control"
	"github.com/FlintyLemming/sshd-qnap/internal/keys"
	"github.com/FlintyLemming/sshd-qnap/internal/paths"
	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
)

// CSRFHeader must be present on every API request. Browsers only send
// custom headers from same-origin scripts, so a page on another site cannot
// drive the API with the admin's QTS cookie.
const CSRFHeader = "X-UserSSHD"

// API serves api.cgi?action=...
type API struct {
	Paths   paths.Paths
	Users   sysuser.DB
	Auth    Authenticator
	Version string
	// Control talks to the daemon; Restart restarts the service.
	Control func(control.Request) (*control.Response, error)
	Restart func() error
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(format string, a ...any) error {
	return &apiError{http.StatusBadRequest, fmt.Sprintf(format, a...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")

	if r.Header.Get(CSRFHeader) != "1" {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "缺少请求头，已拒绝"})
		return
	}
	user, admin, err := a.Auth.Check(r)
	if errors.Is(err, ErrNotLoggedIn) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "未登录 QTS 或会话已过期，请重新登录 QTS 后再打开本应用", "code": "login"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "无法验证 QTS 登录状态：" + err.Error()})
		return
	}
	if !admin {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "仅 QTS 管理员可以使用本应用", "code": "admin"})
		return
	}

	action := r.URL.Query().Get("action")
	var data any
	switch {
	case r.Method == http.MethodGet && action == "status":
		data, err = a.status(user)
	case r.Method == http.MethodGet && action == "users":
		data, err = a.users()
	case r.Method == http.MethodGet && action == "logs":
		data, err = a.logs()
	case r.Method == http.MethodPost && action == "settings":
		data, err = a.saveSettings(r)
	case r.Method == http.MethodPost && action == "user":
		data, err = a.saveUser(r)
	case r.Method == http.MethodPost && action == "add_keys":
		data, err = a.addKeys(r)
	case r.Method == http.MethodPost && action == "delete_key":
		data, err = a.deleteKey(r)
	case r.Method == http.MethodPost && action == "remove_user":
		data, err = a.removeUser(r)
	case r.Method == http.MethodPost && action == "kick":
		data, err = a.kick(r)
	case r.Method == http.MethodPost && action == "restart":
		data, err = a.restart()
	default:
		err = &apiError{http.StatusNotFound, "未知操作"}
	}
	if err != nil {
		status := http.StatusInternalServerError
		var ae *apiError
		if errors.As(err, &ae) {
			status = ae.status
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("请求格式错误")
	}
	return nil
}

// ---- status ----

type serviceView struct {
	Running bool            `json:"running"`
	Error   string          `json:"error,omitempty"`
	Status  *control.Status `json:"status,omitempty"`
}

func (a *API) service(cmd string) serviceView {
	resp, err := a.Control(control.Request{Cmd: cmd})
	if err != nil {
		return serviceView{Error: err.Error()}
	}
	return serviceView{Running: true, Status: resp.Status}
}

func (a *API) status(user string) (any, error) {
	cfg, err := config.Load(a.Paths.Config())
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"me":       user,
		"version":  a.Version,
		"settings": cfg.Settings,
		"service":  a.service(control.CmdStatus),
	}, nil
}

// ---- users ----

type keyView struct {
	keys.Info
	Error string `json:"error,omitempty"`
}

type sshView struct {
	Configured bool      `json:"configured"`
	Enabled    bool      `json:"enabled"`
	Mode       string    `json:"mode"`
	Shell      string    `json:"shell"`
	Keys       []keyView `json:"keys"`
}

type userView struct {
	Name    string  `json:"name"`
	UID     uint32  `json:"uid"`
	Home    string  `json:"home"`
	Shell   string  `json:"shell"`
	Exists  bool    `json:"exists"`
	Admin   bool    `json:"admin"`
	Locked  bool    `json:"locked"`
	Regular bool    `json:"regular"`
	SSH     sshView `json:"ssh"`
}

func viewSSH(uc *config.User) sshView {
	if uc == nil {
		return sshView{Mode: config.ModeShell, Keys: []keyView{}}
	}
	v := sshView{Configured: true, Enabled: uc.Enabled, Mode: uc.Mode, Shell: uc.Shell, Keys: []keyView{}}
	for _, line := range uc.Keys {
		p, err := keys.Parse(line)
		if err != nil {
			v.Keys = append(v.Keys, keyView{Error: err.Error()})
			continue
		}
		v.Keys = append(v.Keys, keyView{Info: p.Info})
	}
	return v
}

func (a *API) viewUser(u *sysuser.User) userView {
	return userView{
		Name: u.Name, UID: u.UID, Home: u.Home, Shell: u.Shell, Exists: true,
		Admin:   a.Users.IsAdmin(u),
		Locked:  a.Users.Locked(u.Name),
		Regular: sysuser.IsRegular(*u),
	}
}

func (a *API) users() (any, error) {
	cfg, err := config.Load(a.Paths.Config())
	if err != nil {
		return nil, err
	}
	all, err := a.Users.List()
	if err != nil {
		return nil, fmt.Errorf("读取系统用户失败：%w", err)
	}
	seen := map[string]bool{}
	out := []userView{}
	for i := range all {
		u := &all[i]
		if !sysuser.IsRegular(*u) && cfg.Users[u.Name] == nil {
			continue
		}
		v := a.viewUser(u)
		v.SSH = viewSSH(cfg.Users[u.Name])
		out = append(out, v)
		seen[u.Name] = true
	}
	// Entries for accounts outside /etc/passwd (domain users) or deleted
	// accounts.
	for name, uc := range cfg.Users {
		if seen[name] {
			continue
		}
		v := userView{Name: name}
		if u, err := a.Users.Lookup(name); err == nil {
			v = a.viewUser(u)
		}
		v.SSH = viewSSH(uc)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func (a *API) oneUser(name string) (any, error) {
	list, err := a.users()
	if err != nil {
		return nil, err
	}
	for _, u := range list.([]userView) {
		if u.Name == name {
			return u, nil
		}
	}
	return nil, &apiError{http.StatusNotFound, "用户不存在"}
}

// ---- mutations ----

// applied re-reads the config in the daemon so the change takes effect
// (and revoked sessions are closed) before the response.
func (a *API) applied() serviceView { return a.service(control.CmdReload) }

func (a *API) saveSettings(r *http.Request) (any, error) {
	var s config.Settings
	if err := decode(r, &s); err != nil {
		return nil, err
	}
	if _, err := config.Update(a.Paths.Config(), func(c *config.Config) error {
		c.Settings = s
		return nil
	}); err != nil {
		return nil, badRequest("%v", err)
	}
	return map[string]any{"settings": s, "service": a.applied()}, nil
}

func (a *API) requireAccount(name string) error {
	if err := config.ValidUserName(name); err != nil {
		return badRequest("%v", err)
	}
	if _, err := a.Users.Lookup(name); err != nil {
		return badRequest("NAS 上不存在用户 %s", name)
	}
	return nil
}

func (a *API) saveUser(r *http.Request) (any, error) {
	var req struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Mode    string `json:"mode"`
		Shell   string `json:"shell"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if err := a.requireAccount(req.Name); err != nil {
		return nil, err
	}
	if req.Mode == "" {
		req.Mode = config.ModeShell
	}
	req.Shell = strings.TrimSpace(req.Shell)
	if req.Shell != "" {
		if fi, err := os.Stat(req.Shell); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			return nil, badRequest("登录 Shell %s 不存在或不可执行", req.Shell)
		}
	}
	if _, err := config.Update(a.Paths.Config(), func(c *config.Config) error {
		u := c.Users[req.Name]
		if u == nil {
			u = &config.User{Keys: []string{}}
			c.Users[req.Name] = u
		}
		u.Enabled, u.Mode, u.Shell = req.Enabled, req.Mode, req.Shell
		return nil
	}); err != nil {
		return nil, badRequest("%v", err)
	}
	a.applied()
	return a.oneUser(req.Name)
}

func (a *API) addKeys(r *http.Request) (any, error) {
	var req struct {
		Name string `json:"name"`
		Text string `json:"text"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if err := a.requireAccount(req.Name); err != nil {
		return nil, err
	}
	parsed, lineErrs := keys.ParseText(req.Text)
	if len(parsed) == 0 && len(lineErrs) == 0 {
		return nil, badRequest("请粘贴至少一个公钥")
	}
	added, dup := []keys.Info{}, 0
	if len(parsed) > 0 {
		if _, err := config.Update(a.Paths.Config(), func(c *config.Config) error {
			u := c.Users[req.Name]
			if u == nil {
				u = &config.User{Mode: config.ModeShell, Keys: []string{}}
				c.Users[req.Name] = u
			}
			have := map[string]bool{}
			for _, line := range u.Keys {
				if p, err := keys.Parse(line); err == nil {
					have[p.Fingerprint] = true
				}
			}
			for _, p := range parsed {
				if have[p.Fingerprint] {
					dup++
					continue
				}
				have[p.Fingerprint] = true
				u.Keys = append(u.Keys, p.Line)
				added = append(added, p.Info)
			}
			return nil
		}); err != nil {
			return nil, badRequest("%v", err)
		}
		a.applied()
	}
	user, err := a.oneUser(req.Name)
	if err != nil {
		return nil, err
	}
	if lineErrs == nil {
		lineErrs = []keys.LineError{}
	}
	return map[string]any{"added": added, "duplicates": dup, "errors": lineErrs, "user": user}, nil
}

func (a *API) deleteKey(r *http.Request) (any, error) {
	var req struct {
		Name  string `json:"name"`
		Index int    `json:"index"`
		// Fingerprint guards against deleting the wrong key when the list
		// changed in another window; empty for unparseable entries.
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if _, err := config.Update(a.Paths.Config(), func(c *config.Config) error {
		u := c.Users[req.Name]
		if u == nil || req.Index < 0 || req.Index >= len(u.Keys) {
			return badRequest("公钥不存在，请刷新后重试")
		}
		fp := ""
		if p, err := keys.Parse(u.Keys[req.Index]); err == nil {
			fp = p.Fingerprint
		}
		if fp != req.Fingerprint {
			return badRequest("公钥列表已变化，请刷新后重试")
		}
		u.Keys = append(u.Keys[:req.Index], u.Keys[req.Index+1:]...)
		return nil
	}); err != nil {
		return nil, err
	}
	a.applied()
	return a.oneUser(req.Name)
}

func (a *API) removeUser(r *http.Request) (any, error) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if _, err := config.Update(a.Paths.Config(), func(c *config.Config) error {
		delete(c.Users, req.Name)
		return nil
	}); err != nil {
		return nil, err
	}
	a.applied()
	return map[string]any{"removed": req.Name}, nil
}

func (a *API) kick(r *http.Request) (any, error) {
	var req struct {
		ID uint64 `json:"id"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	resp, err := a.Control(control.Request{Cmd: control.CmdKick, ID: req.ID})
	if err != nil {
		return nil, badRequest("%v", err)
	}
	return serviceView{Running: true, Status: resp.Status}, nil
}

func (a *API) restart() (any, error) {
	if a.Restart == nil {
		return nil, badRequest("当前环境不支持重启服务")
	}
	if err := a.Restart(); err != nil {
		return nil, err
	}
	return map[string]any{"restarting": true}, nil
}

// ---- logs ----

func (a *API) logs() (any, error) {
	const maxBytes = 96 * 1024
	f, err := os.Open(a.Paths.LogFile())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"lines": []string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := fi.Size() - maxBytes
	if off < 0 {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	text := strings.TrimRight(string(b), "\n")
	if text == "" {
		return map[string]any{"lines": []string{}}, nil
	}
	lines := strings.Split(text, "\n")
	if off > 0 && len(lines) > 1 {
		lines = lines[1:] // partial first line
	}
	if len(lines) > 400 {
		lines = lines[len(lines)-400:]
	}
	return map[string]any{"lines": lines}, nil
}
