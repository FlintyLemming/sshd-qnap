package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

type hostKeySpec struct {
	file string
	gen  func() (crypto.PrivateKey, error)
}

var hostKeySpecs = []hostKeySpec{
	{"ssh_host_ed25519_key", func() (crypto.PrivateKey, error) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}},
	{"ssh_host_ecdsa_key", func() (crypto.PrivateKey, error) {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}},
	{"ssh_host_rsa_key", func() (crypto.PrivateKey, error) {
		return rsa.GenerateKey(rand.Reader, 3072)
	}},
}

// loadOrCreateHostKeys loads the host keys in dir, generating any that are
// missing (OpenSSH format, mode 0600, with a .pub next to each).
func loadOrCreateHostKeys(dir string, logger *log.Logger) ([]ssh.Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, spec := range hostKeySpecs {
		p := filepath.Join(dir, spec.file)
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			b, err = generateHostKey(p, spec)
			if err == nil {
				logger.Printf("generated host key %s", p)
			}
		}
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, err
		}
		signers = append(signers, signer)
	}
	return signers, nil
}

func generateHostKey(p string, spec hostKeySpec) ([]byte, error) {
	key, err := spec.gen()
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(block)
	signer, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return nil, err
	}
	_ = os.WriteFile(p+".pub", ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644)
	return b, nil
}
