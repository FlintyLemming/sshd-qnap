// Package config stores the daemon settings and the per-user SSH access
// list (with public keys) in a single JSON file.
//
// The web UI (CGI processes) and the daemon both read it; only the CGI
// writes it, always through Update, which serialises writers with a lock
// file and replaces the file atomically.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ModeShell = "shell" // full login shell, exec, SFTP
	ModeSFTP  = "sftp"  // SFTP subsystem only

	DefaultPort    = 2222
	MaxKeysPerUser = 100
)

// Settings are the server-wide options.
type Settings struct {
	Port          int    `json:"port"`
	ListenAddress string `json:"listen_address"` // "" = all addresses
	// AllowTCPForwarding enables local (direct-tcpip) port forwarding for
	// shell users, e.g. for VS Code Remote-SSH. Remote forwarding and Unix
	// socket forwarding are never offered.
	AllowTCPForwarding bool `json:"allow_tcp_forwarding"`
	// AllowUserAuthorizedKeys also accepts keys from ~/.ssh/authorized_keys
	// of enabled users, in addition to the keys managed in the web UI.
	AllowUserAuthorizedKeys bool `json:"allow_user_authorized_keys"`
	// QTSEventLog writes successful logins to the QTS system event log.
	QTSEventLog bool `json:"qts_event_log"`
}

// User is the SSH access entry of one NAS account.
type User struct {
	Enabled bool     `json:"enabled"`
	Mode    string   `json:"mode"`
	Shell   string   `json:"shell,omitempty"` // overrides the passwd shell
	Keys    []string `json:"keys"`            // canonical authorized_keys lines
}

// Config is the whole file.
type Config struct {
	Settings Settings         `json:"settings"`
	Users    map[string]*User `json:"users"`
}

// Default returns the configuration used when no file exists yet: listening
// on the default port, with nobody allowed in.
func Default() *Config {
	return &Config{
		Settings: Settings{Port: DefaultPort, QTSEventLog: true},
		Users:    map[string]*User{},
	}
}

// Load reads the file at p, returning Default() if it does not exist.
func Load(p string) (*Config, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	c.normalize()
	return c, nil
}

func (c *Config) normalize() {
	if c.Users == nil {
		c.Users = map[string]*User{}
	}
	for name, u := range c.Users {
		if u == nil {
			delete(c.Users, name)
			continue
		}
		if u.Mode == "" {
			u.Mode = ModeShell
		}
		if u.Keys == nil {
			u.Keys = []string{}
		}
	}
}

// Validate checks the values a client could have put in. The messages are
// shown in the web UI.
func (c *Config) Validate() error {
	s := c.Settings
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("端口必须在 1-65535 之间")
	}
	if s.ListenAddress != "" && net.ParseIP(s.ListenAddress) == nil {
		return fmt.Errorf("监听地址必须是 IP 地址，留空表示监听所有地址")
	}
	for name, u := range c.Users {
		if err := ValidUserName(name); err != nil {
			return err
		}
		if u.Mode != ModeShell && u.Mode != ModeSFTP {
			return fmt.Errorf("用户 %s 的权限模式无效", name)
		}
		if err := ValidShell(u.Shell); err != nil {
			return fmt.Errorf("用户 %s：%v", name, err)
		}
		if len(u.Keys) > MaxKeysPerUser {
			return fmt.Errorf("用户 %s 的公钥数量超过上限 %d", name, MaxKeysPerUser)
		}
	}
	return nil
}

// ValidUserName rejects names that cannot be NAS accounts. QTS allows
// multi-byte names, and domain accounts look like DOMAIN\user, so this only
// rules out what would break passwd lookups.
func ValidUserName(name string) error {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return fmt.Errorf("用户名无效")
	}
	if strings.HasPrefix(name, "-") || strings.ContainsAny(name, ":/") {
		return fmt.Errorf("用户名无效：%s", name)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("用户名无效")
		}
	}
	return nil
}

// ValidShell accepts "" (use the account's shell) or an absolute path.
func ValidShell(sh string) error {
	if sh == "" {
		return nil
	}
	if !path.IsAbs(sh) || len(sh) > 256 || strings.ContainsAny(sh, " \t\r\n\x00") {
		return fmt.Errorf("登录 Shell 必须是不含空格的绝对路径")
	}
	return nil
}

// Save writes c to p atomically with mode 0600.
func Save(p string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Update loads the file under an exclusive lock, applies fn, validates and
// saves the result. Nothing is written if fn or validation fails.
func Update(p string, fn func(*Config) error) (*Config, error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	unlock, err := lockFile(p + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock config: %w", err)
	}
	defer unlock()
	c, err := Load(p)
	if err != nil {
		return nil, err
	}
	if err := fn(c); err != nil {
		return nil, err
	}
	c.normalize()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := Save(p, c); err != nil {
		return nil, err
	}
	return c, nil
}
