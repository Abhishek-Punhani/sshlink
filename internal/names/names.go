// Package names cleans and checks text that another computer chose. Such text
// ends up on a terminal and in SSH files, where one stray line break would be a
// new setting.
package names

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// Display returns s safe to print: no control, colour or text-direction
// characters, one line, at most 40 characters.
func Display(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == 40 {
			break
		}
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	if out := strings.TrimSpace(b.String()); out != "" {
		return out
	}
	return "unnamed computer"
}

// Alias turns a name into a word that is safe as an SSH host name: a-z, 0-9 and
// single dashes, never starting with a dash.
func Alias(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		} else {
			dash = true
		}
	}
	if b.Len() == 0 {
		return "computer"
	}
	return b.String()
}

var (
	userRE = regexp.MustCompile(`^[\p{L}\p{N}_][\p{L}\p{N}_. @\\-]{0,103}$`)
	hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	idRE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// User accepts a login name. Nothing that SSH treats specially gets through:
// no leading dash, quote, percent sign, dollar sign or line break.
func User(s string) error {
	if !userRE.MatchString(s) || strings.HasSuffix(s, " ") || strings.HasSuffix(s, `\`) {
		return errors.New("login name has characters that are not safe in SSH settings: " + strconv.QuoteToASCII(s))
	}
	return nil
}

// Address accepts an IP address or a plain host name.
func Address(s string) error {
	if a, err := netip.ParseAddr(s); err == nil && (a.Zone() == "" || hostRE.MatchString(a.Zone())) {
		return nil
	}
	if !hostRE.MatchString(s) {
		return errors.New("not a usable address: " + strconv.QuoteToASCII(s))
	}
	return nil
}

// ID accepts a device number made by this program.
func ID(s string) error {
	if !idRE.MatchString(s) {
		return errors.New("bad device number")
	}
	return nil
}

// Key reads a public key and writes it again from scratch, so a comment, an
// option or a second line cannot come along.
func Key(s string, types ...string) (string, error) {
	k, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(options) > 0 || len(rest) > 0 {
		return "", errors.New("not a plain public key")
	}
	for _, t := range types {
		if k.Type() == t {
			return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), nil
		}
	}
	return "", errors.New("key type not accepted: " + strconv.QuoteToASCII(k.Type()))
}

// Fingerprint is the short form that ssh itself prints.
func Fingerprint(key string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return "unreadable key"
	}
	return ssh.FingerprintSHA256(k)
}
