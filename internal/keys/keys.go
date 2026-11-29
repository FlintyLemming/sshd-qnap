// Package keys validates and normalises authorized_keys lines.
package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

const (
	maxLineLen    = 16 * 1024
	maxCommentLen = 200
	minRSABits    = 2048
)

// ErrBlank is returned for empty lines and comments.
var ErrBlank = errors.New("blank line")

// Info describes a key for display.
type Info struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
	Bits        int    `json:"bits,omitempty"`
}

// Parsed is a validated key.
type Parsed struct {
	Info
	Line string // canonical "type base64 [comment]"
	Key  ssh.PublicKey
}

// Parse validates a single authorized_keys line. Options (from=, command=,
// ...) and certificates are rejected rather than silently ignored, so the
// admin never believes a restriction is in force when it is not.
func Parse(line string) (*Parsed, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, ErrBlank
	}
	if len(line) > maxLineLen {
		return nil, fmt.Errorf("内容过长")
	}
	pk, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("无法识别的公钥格式")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, fmt.Errorf("一行只能包含一个公钥")
	}
	if len(options) > 0 {
		return nil, fmt.Errorf("暂不支持 authorized_keys 选项（如 from=、command=）")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return nil, fmt.Errorf("不支持 SSH 证书，请粘贴普通公钥")
	}
	bits := Bits(pk)
	if strings.HasPrefix(pk.Type(), "ssh-rsa") && bits < minRSABits {
		return nil, fmt.Errorf("RSA 密钥长度至少需要 %d 位（当前 %d 位）", minRSABits, bits)
	}
	comment = cleanComment(comment)
	canon := pk.Type() + " " + base64.StdEncoding.EncodeToString(pk.Marshal())
	if comment != "" {
		canon += " " + comment
	}
	return &Parsed{
		Info: Info{
			Type:        pk.Type(),
			Fingerprint: ssh.FingerprintSHA256(pk),
			Comment:     comment,
			Bits:        bits,
		},
		Line: canon,
		Key:  pk,
	}, nil
}

// LineError reports a line of pasted text that could not be used.
type LineError struct {
	Line  int    `json:"line"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

// ParseText parses pasted text with one key per line, skipping blank lines
// and comments.
func ParseText(text string) ([]*Parsed, []LineError) {
	var out []*Parsed
	var errs []LineError
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		p, err := Parse(line)
		if errors.Is(err, ErrBlank) {
			continue
		}
		if err != nil {
			errs = append(errs, LineError{Line: i + 1, Text: preview(line), Error: err.Error()})
			continue
		}
		out = append(out, p)
	}
	return out, errs
}

// Bits returns the key size in bits, or 0 if unknown.
func Bits(pk ssh.PublicKey) int {
	cpk, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return 0
	}
	switch k := cpk.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	}
	return 0
}

func cleanComment(c string) string {
	c = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, c)
	c = strings.TrimSpace(c)
	if r := []rune(c); len(r) > maxCommentLen {
		c = string(r[:maxCommentLen])
	}
	return c
}

func preview(s string) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 48 {
		return string(r[:24]) + "…" + string(r[len(r)-16:])
	}
	return s
}
