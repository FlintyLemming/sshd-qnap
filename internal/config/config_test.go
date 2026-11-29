package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingGivesDefault(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Settings.Port != DefaultPort || !c.Settings.QTSEventLog || c.Settings.AllowTCPForwarding || len(c.Users) != 0 {
		t.Fatalf("unexpected default: %+v", c)
	}
}

func TestUpdateRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	_, err := Update(p, func(c *Config) error {
		c.Settings.Port = 2022
		c.Users["alice"] = &User{Enabled: true, Keys: []string{"ssh-ed25519 AAAA"}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Settings.Port != 2022 || c.Users["alice"].Mode != ModeShell || !c.Users["alice"].Enabled {
		t.Fatalf("round trip lost data: %+v %+v", c.Settings, c.Users["alice"])
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("config readable by others: %v", fi.Mode())
	}
}

func TestUpdateRejectsInvalidAndKeepsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if _, err := Update(p, func(c *Config) error { c.Settings.Port = 2200; return nil }); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"port":   func(c *Config) { c.Settings.Port = 70000 },
		"listen": func(c *Config) { c.Settings.ListenAddress = "not-an-ip" },
		"mode":   func(c *Config) { c.Users["bob"] = &User{Mode: "root"} },
		"shell":  func(c *Config) { c.Users["bob"] = &User{Shell: "bash"} },
		"name":   func(c *Config) { c.Users["a:b"] = &User{} },
	}
	for name, mut := range cases {
		if _, err := Update(p, func(c *Config) error { mut(c); return nil }); err == nil {
			t.Errorf("%s: invalid config accepted", name)
		}
	}
	sentinel := errors.New("boom")
	if _, err := Update(p, func(c *Config) error { c.Settings.Port = 1; return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("callback error not returned: %v", err)
	}
	c, _ := Load(p)
	if c.Settings.Port != 2200 {
		t.Fatalf("failed update modified the file: port %d", c.Settings.Port)
	}
}

func TestLoadOldFileKeepsNewDefaults(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"settings":{"port":2300},"users":{"bob":{"enabled":true,"keys":null}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Settings.QTSEventLog || c.Users["bob"].Mode != ModeShell || c.Users["bob"].Keys == nil {
		t.Fatalf("defaults not applied: %+v %+v", c.Settings, c.Users["bob"])
	}
}

func TestValidUserName(t *testing.T) {
	for _, ok := range []string{"alice", "张三", `CORP\bob`, "a.b-c_d"} {
		if err := ValidUserName(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-rf", "a:b", "a/b", "a\nb", strings.Repeat("x", 200)} {
		if ValidUserName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
