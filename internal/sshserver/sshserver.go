// Package sshserver looks at this computer's own SSH server. It only looks and
// explains: switching the server on is the user's decision.
package sshserver

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKey asks the SSH server on this computer for its public host key, the
// same way any client would. Nothing leaves the computer.
func HostKey(port int) (string, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	var last error
	for _, algo := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512} {
		var got ssh.PublicKey
		seen := errors.New("seen")
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User:              "sshlink-probe",
			HostKeyAlgorithms: []string{algo},
			HostKeyCallback:   func(_ string, _ net.Addr, k ssh.PublicKey) error { got = k; return seen },
			Timeout:           3 * time.Second,
		})
		if err == nil {
			c.Close()
		}
		if got != nil {
			return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got))), nil
		}
		last = err
		var ne net.Error
		if errors.As(err, &ne) {
			break // no server there: the other key types will not help
		}
	}
	return "", last
}

// HowToTurnOn explains the switch for each system.
func HowToTurnOn(goos string) string {
	switch goos {
	case "darwin":
		return `Open System Settings > General > Sharing and turn on Remote Login.
Click the (i) next to it and allow only your own user.`
	case "windows":
		return `Open Settings > System > Optional features, add "OpenSSH Server",
then open Services, start "OpenSSH SSH Server" and set it to Automatic.`
	default:
		return `Install the OpenSSH server (package openssh-server or openssh), then run
sudo systemctl enable --now ssh     (on some systems the name is sshd)`
	}
}
