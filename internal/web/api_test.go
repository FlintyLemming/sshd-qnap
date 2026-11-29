package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/FlintyLemming/sshd-qnap/internal/config"
	"github.com/FlintyLemming/sshd-qnap/internal/control"
	"github.com/FlintyLemming/sshd-qnap/internal/paths"
	"github.com/FlintyLemming/sshd-qnap/internal/testutil"
)

type fakeAuth struct {
	user  string
	admin bool
	err   error
}

func (f fakeAuth) Check(*http.Request) (string, bool, error) { return f.user, f.admin, f.err }

func newAPI(t *testing.T) *API {
	t.Helper()
	return &API{
		Paths:   paths.Paths{Root: t.TempDir()},
		Users:   testutil.UserDB(t),
		Auth:    fakeAuth{user: "alice", admin: true},
		Version: "test",
		Control: func(control.Request) (*control.Response, error) { return nil, errors.New("not running") },
	}
}

type result struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error"`
	Code  string          `json:"code"`
	Data  json.RawMessage `json:"data"`
}

func call(t *testing.T, a *API, method, action, body string, csrf bool) (int, result) {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, "/api.cgi?action="+action, nil)
	} else {
		r = httptest.NewRequest(method, "/api.cgi?action="+action, strings.NewReader(body))
	}
	if csrf {
		r.Header.Set(CSRFHeader, "1")
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	var res result
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("%s %s: bad JSON %q", method, action, w.Body.String())
	}
	return w.Code, res
}

func TestAccessControl(t *testing.T) {
	a := newAPI(t)
	if code, _ := call(t, a, "GET", "status", "", false); code != http.StatusForbidden {
		t.Errorf("missing CSRF header: %d", code)
	}
	a.Auth = fakeAuth{err: ErrNotLoggedIn}
	if code, res := call(t, a, "GET", "status", "", true); code != http.StatusUnauthorized || res.Code != "login" {
		t.Errorf("not logged in: %d %+v", code, res)
	}
	a.Auth = fakeAuth{user: "bob", admin: false}
	if code, res := call(t, a, "GET", "users", "", true); code != http.StatusForbidden || res.Code != "admin" {
		t.Errorf("non-admin: %d %+v", code, res)
	}
	a.Auth = fakeAuth{user: "alice", admin: true}
	if code, _ := call(t, a, "GET", "status", "", true); code != http.StatusOK {
		t.Errorf("admin: %d", code)
	}
	if code, _ := call(t, a, "GET", "settings", "", true); code != http.StatusNotFound {
		t.Errorf("GET on a POST action: %d", code)
	}
}

func TestUsersList(t *testing.T) {
	a := newAPI(t)
	_, res := call(t, a, "GET", "users", "", true)
	var users []userView
	if err := json.Unmarshal(res.Data, &users); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, u := range users {
		names = append(names, u.Name)
	}
	if strings.Join(names, ",") != "admin,alice,bob,carol" {
		t.Fatalf("users = %v", names)
	}
	if !users[0].Locked || !users[1].Admin || users[2].Admin || users[2].SSH.Configured {
		t.Fatalf("flags: %+v", users)
	}
}

func TestUserAndKeysFlow(t *testing.T) {
	a := newAPI(t)
	if code, _ := call(t, a, "POST", "user", `{"name":"nobody","enabled":true,"mode":"shell"}`, true); code != http.StatusBadRequest {
		t.Fatalf("unknown account accepted: %d", code)
	}
	if code, _ := call(t, a, "POST", "user", `{"name":"bob","enabled":true,"mode":"shell","extra":1}`, true); code != http.StatusBadRequest {
		t.Fatalf("unknown field accepted: %d", code)
	}
	code, res := call(t, a, "POST", "user", `{"name":"bob","enabled":true,"mode":"sftp"}`, true)
	if code != http.StatusOK {
		t.Fatalf("enable bob: %d %s", code, res.Error)
	}

	_, k1 := testutil.NewKey(t, "one")
	_, k2 := testutil.NewKey(t, "two")
	text, _ := json.Marshal(map[string]string{"name": "bob", "text": k1 + "\nbroken line\n" + k2})
	code, res = call(t, a, "POST", "add_keys", string(text), true)
	if code != http.StatusOK {
		t.Fatalf("add_keys: %d %s", code, res.Error)
	}
	var added struct {
		Added      []json.RawMessage `json:"added"`
		Duplicates int               `json:"duplicates"`
		Errors     []json.RawMessage `json:"errors"`
		User       userView          `json:"user"`
	}
	_ = json.Unmarshal(res.Data, &added)
	if len(added.Added) != 2 || len(added.Errors) != 1 || len(added.User.SSH.Keys) != 2 || added.User.SSH.Mode != "sftp" {
		t.Fatalf("add result: %+v", added)
	}
	text, _ = json.Marshal(map[string]string{"name": "bob", "text": k1})
	_, res = call(t, a, "POST", "add_keys", string(text), true)
	_ = json.Unmarshal(res.Data, &added)
	if added.Duplicates != 1 || len(added.Added) != 0 {
		t.Fatalf("duplicate not detected: %+v", added)
	}

	fp := added.User.SSH.Keys[1].Fingerprint
	if code, _ := call(t, a, "POST", "delete_key", `{"name":"bob","index":0,"fingerprint":"`+fp+`"}`, true); code != http.StatusBadRequest {
		t.Fatalf("delete with mismatched fingerprint: %d", code)
	}
	if code, res = call(t, a, "POST", "delete_key", `{"name":"bob","index":1,"fingerprint":"`+fp+`"}`, true); code != http.StatusOK {
		t.Fatalf("delete: %d %s", code, res.Error)
	}
	cfg, _ := config.Load(a.Paths.Config())
	if len(cfg.Users["bob"].Keys) != 1 || !strings.HasSuffix(cfg.Users["bob"].Keys[0], " one") {
		t.Fatalf("keys after delete: %v", cfg.Users["bob"].Keys)
	}

	if code, _ := call(t, a, "POST", "remove_user", `{"name":"bob"}`, true); code != http.StatusOK {
		t.Fatal("remove_user")
	}
	cfg, _ = config.Load(a.Paths.Config())
	if cfg.Users["bob"] != nil {
		t.Fatal("bob still configured")
	}
}

func TestSettings(t *testing.T) {
	a := newAPI(t)
	bad := `{"port":0,"listen_address":"","allow_tcp_forwarding":false,"allow_user_authorized_keys":false,"qts_event_log":true}`
	if code, _ := call(t, a, "POST", "settings", bad, true); code != http.StatusBadRequest {
		t.Fatalf("port 0 accepted: %d", code)
	}
	good := `{"port":2022,"listen_address":"0.0.0.0","allow_tcp_forwarding":true,"allow_user_authorized_keys":false,"qts_event_log":false}`
	if code, res := call(t, a, "POST", "settings", good, true); code != http.StatusOK {
		t.Fatalf("settings: %d %s", code, res.Error)
	}
	cfg, _ := config.Load(a.Paths.Config())
	if cfg.Settings.Port != 2022 || !cfg.Settings.AllowTCPForwarding || cfg.Settings.QTSEventLog {
		t.Fatalf("saved: %+v", cfg.Settings)
	}
}
