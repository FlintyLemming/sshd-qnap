// Package control is the request/response protocol between the web UI (CGI)
// and the running daemon, over a root-only Unix socket.
package control

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// Commands.
const (
	CmdStatus = "status" // report state
	CmdReload = "reload" // re-read config.json now, apply it, report state
	CmdKick   = "kick"   // close connection ID
)

// Request is one command.
type Request struct {
	Cmd string `json:"cmd"`
	ID  uint64 `json:"id,omitempty"`
}

// Response carries the daemon state after the command.
type Response struct {
	OK     bool    `json:"ok"`
	Error  string  `json:"error,omitempty"`
	Status *Status `json:"status,omitempty"`
}

// Status is the live daemon state shown in the web UI.
type Status struct {
	PID           int        `json:"pid"`
	Version       string     `json:"version"`
	Started       time.Time  `json:"started"`
	Listen        string     `json:"listen"`         // address actually bound, "" if none
	DesiredListen string     `json:"desired_listen"` // address from the config
	ListenError   string     `json:"listen_error,omitempty"`
	ConfigError   string     `json:"config_error,omitempty"`
	HostKeys      []HostKey  `json:"host_keys"`
	Connections   []ConnInfo `json:"connections"`
}

// HostKey is a public host key fingerprint.
type HostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// ConnInfo describes an authenticated connection.
type ConnInfo struct {
	ID             uint64    `json:"id"`
	User           string    `json:"user"`
	Remote         string    `json:"remote"`
	Client         string    `json:"client"`
	Started        time.Time `json:"started"`
	KeySource      string    `json:"key_source"` // "managed" or "user_file"
	KeyFingerprint string    `json:"key_fingerprint"`
	Channels       []string  `json:"channels"`
}

// Call sends req to the daemon socket and waits for the reply.
func Call(socket string, req Request) (*Response, error) {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, fmt.Errorf("%s", resp.Error)
	}
	return &resp, nil
}
