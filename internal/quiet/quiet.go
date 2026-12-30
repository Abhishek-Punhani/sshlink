// Package quiet stops the screen library from asking the terminal for its
// background colour each time any sshlink command starts. We do not use the
// answer, and a terminal that never answers costs five seconds.
//
// It works because Go starts packages in the order of their import paths when
// nothing else decides, so this one comes before the library that asks. There is
// a test for that.
package quiet

import "github.com/charmbracelet/lipgloss"

func init() { lipgloss.SetHasDarkBackground(true) }
