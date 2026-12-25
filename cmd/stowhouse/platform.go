package main

// serverCommands are the commands that open the server's own stores (its
// configuration file, PostgreSQL and the blob store) rather than talk to
// a running server. Of replication, the subcommands that ask a running
// server (replicationClientCommands) are not among them.
var serverCommands = map[string]bool{
	"serve": true, "gc": true, "blobs": true, "export": true, "import": true, "migrate": true, "retention": true,
	"audit": true, "admin": true, "support-bundle": true, "replication": true,
}

// windowsServerRefusal is what a server command answers on Windows.
const windowsServerRefusal = `is not supported on Windows: the Windows build is a client.
The server and the commands that open its database and blob store rely on
POSIX file semantics (durable directory syncs, replacing and deleting files
that are open, process groups and Landlock for scanners) and are neither
built for nor tested on Windows. Run the server on Linux, and use this
binary for: artifact, build, release, trash, policy, mcp, sandbox,
replication push and status, bundle verify, check-config, token, version.`

// unsupportedCommand returns why args cannot run on goos, or "" when they
// can. Only Windows refuses anything, and only the server's side: the
// commands of serverCommands.
func unsupportedCommand(goos string, args []string) string {
	if goos != "windows" || len(args) == 0 {
		return ""
	}
	if !serverCommands[args[0]] {
		return ""
	}
	if args[0] == "replication" && len(args) > 1 && replicationClientCommands[args[1]].run != nil {
		return ""
	}
	return "stowhouse " + args[0] + " " + windowsServerRefusal
}
