package sshserver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// AuthorizedKeys returns the file the Windows SSH server reads for this user.
// For members of the Administrators group that is one file shared by all
// administrators, and it may be writable only from an elevated terminal.
func AuthorizedKeys(normal string) (string, func(string) error) {
	if !isAdministrator() {
		return normal, nil
	}
	root := os.Getenv("ProgramData")
	if root == "" {
		root = `C:\ProgramData`
	}
	return filepath.Join(root, "ssh", "administrators_authorized_keys"), func(path string) error {
		// The server ignores the file unless only these two may touch it. The
		// numbers mean Administrators and SYSTEM in every language of Windows.
		out, err := exec.Command("icacls.exe", path, "/inheritance:r", "/grant", "*S-1-5-32-544:F", "/grant", "*S-1-5-18:F").CombinedOutput()
		if err != nil {
			return fmt.Errorf("setting permissions on %s: %w: %s", path, err, out)
		}
		return nil
	}
}

// isAdministrator also says yes in a terminal that is not elevated, because the
// SSH server looks at membership and not at the terminal.
func isAdministrator() bool {
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return false
	}
	for _, g := range groups.AllGroups() {
		if g.Sid.Equals(sid) {
			return true
		}
	}
	return false
}
