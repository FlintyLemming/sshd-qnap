// Package testutil has fixtures shared by tests.
package testutil

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
)

// Passwd mirrors a QTS 5 system: admin is uid 0, people start at 1000,
// service accounts sit below 500.
const Passwd = `admin:x:0:0:administrator,,administrator,:/share/homes/admin:/bin/sh
guest:x:65534:65534:guest:/tmp:/bin/sh
httpdusr:x:99:0:Apache httpd user:/tmp:/bin/sh
alice:x:1000:100:Linux User,,,:/share/homes/alice:/bin/sh
[sshd]:x:110:65534:SSHD Privilege Separation:/var/empty:/bin/sh
bob:x:1001:100:Linux User,,,:/share/homes/bob:/bin/sh
carol:x:1002:100:Linux User,,,:/share/homes/carol:/sbin/nologin
svc:x:100:101:Linux User,,,:/dev/null:/bin/false
`

// Group puts alice in administrators (gid 0).
const Group = `administrators:x:0:admin,alice
everyone:x:100:admin,alice,bob,carol
guest:x:65534:guest
`

// Shadow locks admin (QTS disables it with "!") and expired carol.
const Shadow = `admin:!$1$abc$def:20755:0:99999:7:::
guest:$1$x$y:14233:0:99999:7:::
alice:$1$x$y:20755:0:99999:7:::
bob:$1$x$y:20209:0:99999:7:::
carol:$1$x$y:20209:0:99999:7::20000:
`

// UserDB writes the fixture files into a temp dir.
func UserDB(t *testing.T) sysuser.DB {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return sysuser.DB{
		PasswdFile: write("passwd", Passwd),
		GroupFile:  write("group", Group),
		ShadowFile: write("shadow", Shadow),
		Now:        func() time.Time { return time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC) },
	}
}

// NewKey returns a fresh ed25519 signer and its authorized_keys line.
func NewKey(t *testing.T, comment string) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return s, line
}
