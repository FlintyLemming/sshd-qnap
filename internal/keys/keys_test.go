package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/FlintyLemming/sshd-qnap/internal/testutil"
)

func rsaLine(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

func TestParseCanonicalises(t *testing.T) {
	signer, line := testutil.NewKey(t, "alice@laptop  work\x07")
	p, err := Parse("  " + line + "  \r")
	if err != nil {
		t.Fatal(err)
	}
	if p.Type != "ssh-ed25519" || p.Bits != 256 || p.Comment != "alice@laptop  work" {
		t.Fatalf("bad info: %+v", p.Info)
	}
	if p.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("fingerprint mismatch")
	}
	again, err := Parse(p.Line)
	if err != nil || again.Line != p.Line {
		t.Fatalf("canonical line does not round-trip: %q %v", p.Line, err)
	}
}

func TestParseRejects(t *testing.T) {
	_, line := testutil.NewKey(t, "")
	cases := map[string]string{
		"options": `from="10.0.0.1" ` + line,
		"garbage": "ssh-ed25519 notbase64!!",
		"rsa1024": rsaLine(t, 1024),
	}
	for name, in := range cases {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Parse("# comment"); !errors.Is(err, ErrBlank) {
		t.Errorf("comment: %v", err)
	}
	if _, err := Parse(rsaLine(t, 2048)); err != nil {
		t.Errorf("rsa 2048 rejected: %v", err)
	}
}

func TestParseRejectsCertificate(t *testing.T) {
	caSigner, _ := testutil.NewKey(t, "")
	userSigner, _ := testutil.NewKey(t, "")
	cert := &ssh.Certificate{Key: userSigner.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"bob"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(string(ssh.MarshalAuthorizedKey(cert))); err == nil {
		t.Fatal("certificate accepted")
	}
}

func TestParseText(t *testing.T) {
	_, a := testutil.NewKey(t, "a")
	_, b := testutil.NewKey(t, "b")
	text := a + "\r\n\n# note\nnot a key\n" + b + "\n"
	got, errs := ParseText(text)
	if len(got) != 2 || got[0].Comment != "a" || got[1].Comment != "b" {
		t.Fatalf("parsed %d keys", len(got))
	}
	if len(errs) != 1 || errs[0].Line != 4 {
		t.Fatalf("errors: %+v", errs)
	}
}
