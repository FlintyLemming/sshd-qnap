// Package sysuser reads NAS accounts from passwd/group/shadow.
//
// The binary is built with CGO disabled, so NSS is not available; local
// accounts come from the files, and domain accounts (AD/LDAP via winbind)
// fall back to the getent and id commands.
package sysuser

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ErrNotFound means no such account.
var ErrNotFound = errors.New("user not found")

// User is a passwd entry.
type User struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// DB reads account files. The zero value is not useful; use System().
type DB struct {
	PasswdFile string
	GroupFile  string
	ShadowFile string
	// UseCommands enables the getent/id fallbacks for accounts that are
	// not in PasswdFile (domain users).
	UseCommands bool
	Now         func() time.Time
}

// System returns a DB reading the real system files.
func System() DB {
	return DB{
		PasswdFile:  "/etc/passwd",
		GroupFile:   "/etc/group",
		ShadowFile:  "/etc/shadow",
		UseCommands: true,
		Now:         time.Now,
	}
}

func readLines(path string, fn func(fields []string) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		if !fn(strings.Split(line, ":")) {
			break
		}
	}
	return sc.Err()
}

func parsePasswd(f []string) (User, bool) {
	if len(f) != 7 || f[0] == "" {
		return User{}, false
	}
	uid, err1 := strconv.ParseUint(f[2], 10, 32)
	gid, err2 := strconv.ParseUint(f[3], 10, 32)
	if err1 != nil || err2 != nil {
		return User{}, false
	}
	return User{Name: f[0], UID: uint32(uid), GID: uint32(gid), Home: f[5], Shell: f[6]}, true
}

// List returns every entry of the passwd file.
func (db DB) List() ([]User, error) {
	var users []User
	err := readLines(db.PasswdFile, func(f []string) bool {
		if u, ok := parsePasswd(f); ok {
			users = append(users, u)
		}
		return true
	})
	return users, err
}

// Lookup finds an account by name.
func (db DB) Lookup(name string) (*User, error) {
	if name == "" || strings.ContainsAny(name, ":\n\x00") {
		return nil, ErrNotFound
	}
	var found *User
	err := readLines(db.PasswdFile, func(f []string) bool {
		if len(f) > 0 && f[0] == name {
			if u, ok := parsePasswd(f); ok {
				found = &u
				return false
			}
		}
		return true
	})
	if found != nil {
		return found, nil
	}
	if db.UseCommands && !strings.HasPrefix(name, "-") {
		if out, cerr := exec.Command("getent", "passwd", name).Output(); cerr == nil {
			line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
			if u, ok := parsePasswd(strings.Split(line, ":")); ok && u.Name == name {
				return &u, nil
			}
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return nil, ErrNotFound
}

// inPasswdFile reports whether name is a local account.
func (db DB) inPasswdFile(name string) bool {
	found := false
	_ = readLines(db.PasswdFile, func(f []string) bool {
		if len(f) > 0 && f[0] == name {
			found = true
			return false
		}
		return true
	})
	return found
}

// GroupIDs returns the primary and supplementary group IDs of u.
func (db DB) GroupIDs(u *User) []uint32 {
	ids := []uint32{u.GID}
	add := func(id uint32) {
		for _, x := range ids {
			if x == id {
				return
			}
		}
		ids = append(ids, id)
	}
	_ = readLines(db.GroupFile, func(f []string) bool {
		if len(f) < 4 {
			return true
		}
		gid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			return true
		}
		for _, m := range strings.Split(f[3], ",") {
			if strings.TrimSpace(m) == u.Name {
				add(uint32(gid))
				break
			}
		}
		return true
	})
	if db.UseCommands && !db.inPasswdFile(u.Name) && !strings.HasPrefix(u.Name, "-") {
		if out, err := exec.Command("id", "-G", u.Name).Output(); err == nil {
			for _, s := range strings.Fields(string(out)) {
				if gid, err := strconv.ParseUint(s, 10, 32); err == nil {
					add(uint32(gid))
				}
			}
		}
	}
	return ids
}

// IsAdmin reports whether u is root or in the administrators group
// (gid 0 on QTS).
func (db DB) IsAdmin(u *User) bool {
	if u.UID == 0 {
		return true
	}
	for _, g := range db.GroupIDs(u) {
		if g == 0 {
			return true
		}
	}
	return false
}

// Locked reports whether the account is disabled: QTS disables an account
// by prefixing its shadow password with "!", and an expiry date in the past
// also locks it. Accounts missing from the shadow file (domain users) are
// not considered locked.
func (db DB) Locked(name string) bool {
	locked := false
	_ = readLines(db.ShadowFile, func(f []string) bool {
		if len(f) < 2 || f[0] != name {
			return true
		}
		if strings.HasPrefix(f[1], "!") {
			locked = true
		}
		if len(f) > 7 && f[7] != "" {
			if exp, err := strconv.ParseInt(f[7], 10, 64); err == nil && exp > 0 {
				now := time.Now
				if db.Now != nil {
					now = db.Now
				}
				today := now().Unix() / 86400
				if today > exp {
					locked = true
				}
			}
		}
		return false
	})
	return locked
}

// IsRegular reports whether u is a person's account rather than a service
// account: QTS creates users from uid 500 (or 1000) up, and "admin" is uid 0.
func IsRegular(u User) bool {
	if u.UID == 0 {
		return u.Name == "admin"
	}
	return u.UID >= 500 && u.UID < 65534 && !strings.HasPrefix(u.Name, "[")
}
