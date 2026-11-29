package sysuser_test

import (
	"errors"
	"testing"

	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
	"github.com/FlintyLemming/sshd-qnap/internal/testutil"
)

func TestLookupAndGroups(t *testing.T) {
	db := testutil.UserDB(t)
	u, err := db.Lookup("alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.UID != 1000 || u.GID != 100 || u.Home != "/share/homes/alice" || u.Shell != "/bin/sh" {
		t.Fatalf("bad user: %+v", u)
	}
	if g := db.GroupIDs(u); len(g) != 2 || g[0] != 100 || g[1] != 0 {
		t.Fatalf("groups: %v", g)
	}
	if !db.IsAdmin(u) {
		t.Fatal("alice is in administrators")
	}
	bob, _ := db.Lookup("bob")
	if db.IsAdmin(bob) {
		t.Fatal("bob is not an admin")
	}
	if _, err := db.Lookup("nobody"); !errors.Is(err, sysuser.ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	if _, err := db.Lookup("alice:x"); !errors.Is(err, sysuser.ErrNotFound) {
		t.Fatalf("colon name: %v", err)
	}
}

func TestLocked(t *testing.T) {
	db := testutil.UserDB(t)
	for name, want := range map[string]bool{"admin": true, "alice": false, "carol": true, "domainuser": false} {
		if got := db.Locked(name); got != want {
			t.Errorf("Locked(%s) = %v, want %v", name, got, want)
		}
	}
}

func TestIsRegular(t *testing.T) {
	db := testutil.UserDB(t)
	all, err := db.List()
	if err != nil {
		t.Fatal(err)
	}
	var regular []string
	for _, u := range all {
		if sysuser.IsRegular(u) {
			regular = append(regular, u.Name)
		}
	}
	want := []string{"admin", "alice", "bob", "carol"}
	if len(regular) != len(want) {
		t.Fatalf("regular = %v, want %v", regular, want)
	}
	for i := range want {
		if regular[i] != want[i] {
			t.Fatalf("regular = %v, want %v", regular, want)
		}
	}
}
