package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestUnsupportedCommand checks that the Windows build refuses the server
// and the commands that open its stores, and nothing else, and that no
// other system refuses anything. It runs everywhere: the system is an
// argument.
func TestUnsupportedCommand(t *testing.T) {
	server := [][]string{
		{"serve", "-config", "x.yaml"}, {"gc"}, {"gc", "check"}, {"blobs", "copy"}, {"export"}, {"import"},
		{"migrate", "status"}, {"migrate", "nexus"}, {"retention"}, {"audit", "verify"}, {"admin", "list"},
		{"support-bundle"}, {"replication", "reseed", "repo"}, {"replication", "seed"}, {"replication"},
	}
	client := [][]string{
		{"version"}, {"help"}, {"check-config", "-config", "x.yaml"}, {"token", "new"}, {"bundle", "verify", "f"},
		{"policy", "explain"}, {"mcp"}, {"artifact", "put"}, {"build", "publish"}, {"release", "verify"},
		{"trash", "ls"}, {"sandbox", "setup"}, {"replication", "push"}, {"replication", "status"}, {"nonsense"}, {},
	}
	for _, args := range server {
		why := unsupportedCommand("windows", args)
		if !strings.Contains(why, "not supported on Windows") || !strings.HasPrefix(why, "stowhouse "+args[0]+" ") {
			t.Errorf("windows %v: %q, want a refusal", args, why)
		}
		for _, goos := range []string{"linux", "darwin", "freebsd"} {
			if why := unsupportedCommand(goos, args); why != "" {
				t.Errorf("%s %v refused: %s", goos, args, why)
			}
		}
	}
	for _, args := range client {
		if why := unsupportedCommand("windows", args); why != "" {
			t.Errorf("windows %v refused: %s", args, why)
		}
	}
	// Every client subcommand of replication is exempt, and no other.
	for name := range replicationClientCommands {
		if why := unsupportedCommand("windows", []string{"replication", name}); why != "" {
			t.Errorf("windows replication %s refused", name)
		}
	}
	// A server command that the usage does not know was renamed or removed.
	var help bytes.Buffer
	usage(&help)
	for cmd := range serverCommands {
		if !strings.Contains(help.String(), "\n  "+cmd+" ") {
			t.Errorf("server command %q is not in the usage", cmd)
		}
	}
}
