//go:build !windows

package sshserver

// AuthorizedKeys returns the file the SSH server reads for this user.
func AuthorizedKeys(normal string) (string, func(string) error) { return normal, nil }
