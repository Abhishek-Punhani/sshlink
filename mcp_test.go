package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Abhishek-Punhani/sshlink/internal/store"
)

// Talks to the real MCP server the way an AI app does.
func TestMCP(t *testing.T) {
	s, err := store.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ0r3Dq1kYJv5yq0mQ1k0m0Yb0m0f0c0a0Jx0Zy0k0ab"
	for i, n := range []string{"open", "closed", "one-way"} {
		if _, err := s.Add(store.Peer{ID: strings.Repeat(string(rune('a'+i)), 32), Alias: n, User: "me", Address: "10.0.0.9", Port: 22, LoginKey: key, HostKeys: []string{key}, CanConnect: n != "one-way"}); err != nil {
			t.Fatal(err)
		}
	}
	allow := func(n string, v bool) {
		if err := s.Update(n, func(p *store.Peer) { p.Agents = v }); err != nil {
			t.Fatal(err)
		}
	}
	allow("open", true)
	allow("one-way", true) // allowed by mistake; it takes no logins anyway

	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	if _, err := newMCP(s).Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	c, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 1 || !tools.Tools[0].Annotations.ReadOnlyHint {
		t.Fatalf("want one read-only tool: %+v %v", tools, err)
	}
	call := func(name string) (string, bool) {
		r, err := c.CallTool(ctx, &mcp.CallToolParams{Name: "ssh_command", Arguments: map[string]any{"computer": name}})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(r)
		return string(b), r.IsError
	}
	if out, bad := call(""); bad || !strings.Contains(out, "open") || strings.Contains(out, "closed") || strings.Contains(out, "one-way") {
		t.Error("list:", out)
	}
	out, bad := call("open")
	if bad || !strings.Contains(out, "ssh -F") {
		t.Error("command:", out)
	}
	for _, leak := range []string{"AAAA", "10.0.0.9", "PRIVATE", "id_ed25519"} {
		if strings.Contains(out, leak) {
			t.Errorf("answer contains %q", leak)
		}
	}
	closed, bad1 := call("closed")
	missing, bad2 := call("no-such")
	inject, bad3 := call("open; rm -rf ~")
	if !bad1 || !bad2 || !bad3 || closed != missing || missing != inject {
		t.Error("answers tell apart hidden and missing computers:", closed, missing, inject)
	}
	allow("open", false)
	if _, bad := call("open"); !bad {
		t.Error("permission taken away, but the running MCP still answers")
	}
}
