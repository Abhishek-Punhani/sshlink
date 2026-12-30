package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

type commandInput struct {
	Computer string `json:"computer,omitempty" jsonschema:"name of the computer; leave it out to get the names you may use"`
}

type commandOutput struct {
	Command   string   `json:"command,omitempty" jsonschema:"the ssh command to run"`
	Computers []string `json:"computers,omitempty" jsonschema:"computers the user allowed for agents"`
}

// The same answer for "not allowed" and "does not exist": an agent does not
// learn which other computers the user has.
var errNotForAgents = errors.New("no computer with that name is allowed for agents; the user can allow one with: sshlink agent allow NAME")

func newMCP(st *store.Store) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "sshlink", Version: version}, nil)
	no := false
	mcp.AddTool(s, &mcp.Tool{
		Name:        "ssh_command",
		Description: "Returns the ssh command that connects to one of the user's own computers. It does not connect, run anything or return any secret. Only computers the user allowed for agents are available.",
		Annotations: &mcp.ToolAnnotations{Title: "Get SSH command", ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &no, OpenWorldHint: &no},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in commandInput) (*mcp.CallToolResult, commandOutput, error) {
		out, err := agentAnswer(st, in.Computer)
		return nil, out, err
	})
	return s
}

// agentAnswer reads the list fresh each time, so taking a permission away works
// at once, also for an MCP that is already running.
func agentAnswer(s *store.Store, want string) (commandOutput, error) {
	st, err := s.Read()
	if err != nil {
		return commandOutput{}, errors.New("could not read the list of computers")
	}
	out := commandOutput{}
	for _, p := range st.Peers {
		if !p.Agents || !p.CanConnect {
			continue
		}
		if want == "" {
			out.Computers = append(out.Computers, p.Alias)
		} else if p.Alias == want {
			out.Command = strings.Join(sshCommand(s, p), " ")
			return out, nil
		}
	}
	if want != "" {
		return out, errNotForAgents
	}
	return out, nil
}

func cmdMCP(s *store.Store, args []string, out io.Writer) error {
	switch {
	case len(args) == 0:
		return newMCP(s).Run(context.Background(), &mcp.StdioTransport{})
	case len(args) == 1 && args[0] == "add":
		if err := addToCodingTool(); err != nil {
			return err
		}
		fmt.Fprintln(out, "Added. New sessions of the AI coding tool can use it.")
		return nil
	case len(args) == 2 && args[0] == "bundle":
		return writeBundle(args[1])
	}
	return errors.New("use: sshlink mcp, sshlink mcp add, or sshlink mcp bundle FILE")
}

// addToCodingTool uses the tool's own command, so its settings file is
// changed by the program that owns it.
func addToCodingTool() error {
	tool, err := findTool()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	add := func() (string, error) {
		b, err := exec.Command(tool, "mcp", "add", "--scope", "user", "sshlink", "--", exe, "mcp").CombinedOutput()
		return strings.TrimSpace(string(b)), err
	}
	said, err := add()
	if err != nil && strings.Contains(said, "already exists") {
		// An older entry may point to a place where this program no longer is.
		exec.Command(tool, "mcp", "remove", "--scope", "user", "sshlink").Run()
		said, err = add()
	}
	if err != nil {
		return fmt.Errorf("the AI coding tool said: %s", said)
	}
	return nil
}

// findTool also looks in the usual places: an app that was started with a
// click does not get the PATH of a terminal.
func findTool() (string, error) {
	if p, err := exec.LookPath("claude"); err == nil {
		return p, nil
	}
	home, _ := os.UserHomeDir()
	for _, p := range []string{filepath.Join(home, ".local/bin/claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude"} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("no AI coding tool that sshlink knows was found; use Copy setup, or see the README")
}

// writeBundle makes the file that a desktop AI app installs with a
// double click: a zip with a description and this program inside.
func writeBundle(path string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	prog, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	platform, name := runtime.GOOS, "sshlink"
	if platform == "windows" {
		platform, name = "win32", "sshlink.exe"
	}
	manifest, err := json.MarshalIndent(map[string]any{
		"manifest_version": "0.3",
		"name":             "sshlink",
		"display_name":     "sshlink",
		"version":          version,
		"description":      "Gives the AI app the ssh command for the computers you allowed in sshlink. No keys or passwords.",
		"author":           map[string]string{"name": "sshlink"},
		"server": map[string]any{
			"type": "binary", "entry_point": "server/" + name,
			"mcp_config": map[string]any{"command": "${__dirname}/server/" + name, "args": []string{"mcp"}},
		},
		"tools":         []map[string]string{{"name": "ssh_command", "description": "Returns the ssh command for one of your allowed computers"}},
		"compatibility": map[string]any{"platforms": []string{platform}},
	}, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	for _, e := range []struct {
		name string
		mode os.FileMode
		data []byte
	}{{"manifest.json", 0o644, manifest}, {"server/" + name, 0o755, prog}} {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(e.mode)
		w, err := z.CreateHeader(h)
		if err == nil {
			_, err = w.Write(e.data)
		}
		if err != nil {
			f.Close()
			return err
		}
	}
	return errors.Join(z.Close(), f.Close())
}
