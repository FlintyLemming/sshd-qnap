//go:build unix

package server

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/FlintyLemming/sshd-qnap/internal/sysuser"
)

// ownedSafely is a StrictModes-style check: owned by the user (or root) and
// not writable by group or others. QTS home folders themselves are mode 770
// with group "everyone", so only ~/.ssh and the file are checked; requiring
// the user's ownership there is what stops another user from planting keys.
func ownedSafely(fi os.FileInfo, uid uint32) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if st.Uid != uid && st.Uid != 0 {
		return false
	}
	return fi.Mode().Perm()&0o022 == 0
}

// userFileHasKey reports whether key is listed in ~/.ssh/authorized_keys.
// The daemon reads it as root, so symlinks are refused and ownership is
// checked on the opened file.
func userFileHasKey(u *sysuser.User, key ssh.PublicKey) bool {
	dir := filepath.Join(u.Home, ".ssh")
	di, err := os.Lstat(dir)
	if err != nil || !di.IsDir() || !ownedSafely(di, u.UID) {
		return false
	}
	fd, err := unix.Open(filepath.Join(dir, "authorized_keys"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "authorized_keys")
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !ownedSafely(fi, u.UID) {
		return false
	}
	want := key.Marshal()
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pk, _, options, _, err := ssh.ParseAuthorizedKey(line)
		// Lines with options are skipped: they are not enforced here.
		if err == nil && len(options) == 0 && bytes.Equal(pk.Marshal(), want) {
			return true
		}
	}
	return false
}
