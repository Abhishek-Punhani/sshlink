package main

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestLicenses(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	all := append(strings.Fields(string(out)), "Go")
	slices.Sort(all)
	for _, m := range slices.Compact(all) {
		if !strings.Contains(licenses, "\n==== "+m+"\n") {
			t.Errorf("no licence for %s; run scripts/licenses.sh", m)
		}
	}
}
