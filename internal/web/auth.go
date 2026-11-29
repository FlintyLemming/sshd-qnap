package web

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// ErrNotLoggedIn means the request carries no valid QTS session.
var ErrNotLoggedIn = errors.New("not logged in")

// Authenticator identifies the QTS user behind a request.
type Authenticator interface {
	Check(r *http.Request) (user string, admin bool, err error)
}

// QTSAuth validates the browser's QTS session (the NAS_SID cookie set by
// the QTS login page) against authLogin.cgi on the local QTS web server.
type QTSAuth struct {
	Endpoints []string
	Client    *http.Client
}

// NewQTSAuth targets the internal QTS CGI server (thttpd on 58080), falling
// back to the configured system web port.
func NewQTSAuth() *QTSAuth {
	eps := []string{"http://127.0.0.1:58080/cgi-bin/authLogin.cgi"}
	if out, err := exec.Command("/sbin/getcfg", "System", "Web Access Port", "-f", "/etc/config/uLinux.conf").Output(); err == nil {
		if port := strings.TrimSpace(string(out)); port != "" && port != "58080" {
			eps = append(eps, "http://127.0.0.1:"+port+"/cgi-bin/authLogin.cgi")
		}
	}
	return &QTSAuth{Endpoints: eps, Client: &http.Client{Timeout: 5 * time.Second}}
}

type authXML struct {
	AuthPassed string `xml:"authPassed"`
	Username   string `xml:"username"`
	IsAdmin    string `xml:"isAdmin"`
}

func sessionID(r *http.Request) string {
	for _, name := range []string{"NAS_SID", "nas_sid"} {
		if c, err := r.Cookie(name); err == nil && strings.TrimSpace(c.Value) != "" {
			return strings.TrimSpace(c.Value)
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("sid"))
}

// Check implements Authenticator.
func (a *QTSAuth) Check(r *http.Request) (string, bool, error) {
	sid := sessionID(r)
	if sid == "" {
		return "", false, ErrNotLoggedIn
	}
	var lastErr error
	for _, ep := range a.Endpoints {
		resp, err := a.Client.Get(ep + "?sid=" + url.QueryEscape(sid))
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("authLogin.cgi returned HTTP %d", resp.StatusCode)
			continue
		}
		var x authXML
		if err := xml.Unmarshal(body, &x); err != nil {
			lastErr = fmt.Errorf("invalid authLogin.cgi response: %w", err)
			continue
		}
		if strings.TrimSpace(x.AuthPassed) != "1" {
			return "", false, ErrNotLoggedIn
		}
		return strings.TrimSpace(x.Username), strings.TrimSpace(x.IsAdmin) == "1", nil
	}
	return "", false, fmt.Errorf("verify QTS session: %w", lastErr)
}

// NoAuth treats every request as an administrator. Development only.
type NoAuth struct{}

// Check implements Authenticator.
func (NoAuth) Check(*http.Request) (string, bool, error) { return "dev-admin", true, nil }
