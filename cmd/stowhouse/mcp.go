package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/client"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/lockfile"
	"github.com/stowhouse/stowhouse/internal/mcp"
)

const mcpUsage = `usage: stowhouse mcp -url URL [-token-env NAME | -token-file FILE] [-lockfiles] [-allow-plain-http]

Speaks the Model Context Protocol on stdin and stdout, for an agent that starts it.
Its tools ask the server's API, with the rights of the token, and only read.
The token is read from $STOWHOUSE_TOKEN unless a flag says otherwise, never from an argument.
It is sent over plain http to another machine only with -allow-plain-http.
With -lockfiles the agent may name a lockfile below the working directory instead of sending
its content. Problems are logged to stderr.
`

// mcpCmd implements `stowhouse mcp` (ADR 0133), a client of the HTTP API.
// stdout carries the protocol and nothing else.
func mcpCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var rawURL, tokenEnv, tokenFile string
	var files, plain bool
	fs := flag.NewFlagSet("stowhouse mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&rawURL, "url", "", "base URL of the server, such as https://stowhouse.example.com (required)")
	fs.StringVar(&tokenEnv, "token-env", defaultTokenEnv, "environment variable holding the token")
	fs.StringVar(&tokenFile, "token-file", "", "file holding the token, instead of -token-env")
	fs.BoolVar(&files, "lockfiles", false, "let the agent name a lockfile below the working directory")
	fs.BoolVar(&plain, "allow-plain-http", false, "send the token over plain http to another machine")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "stowhouse: %s\n%s", msg, mcpUsage)
		return 2
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "token-env" })
	u, err := url.Parse(rawURL)
	switch {
	case rawURL == "" || fs.NArg() > 0:
		return usage("-url is needed, and nothing but flags")
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "":
		return usage("-url is not an http or https URL")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return usage("-url takes no user, query or fragment; the token is read from the environment or a file")
	case u.Scheme == "http" && !config.IsLoopbackHost(u.Hostname()) && !plain:
		return usage("-url is plain http: the token would cross the network readable; use https, or -allow-plain-http")
	case tokenFile != "" && explicit:
		return usage("-token-env and -token-file exclude each other")
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "stowhouse: %s\n", printable(err.Error()))
		return 1
	}
	token, from, err := readToken(tokenEnv, tokenFile, nil)
	if err == nil && token == "" {
		err = fmt.Errorf("%s is empty: it must hold a token of the server", from)
	}
	if err != nil {
		return fail(err)
	}
	c, err := client.New(client.Options{URL: rawURL, Token: token, AllowHTTP: plain, Agent: "stowhouse-mcp", Attempts: 3})
	if err != nil {
		return fail(err)
	}
	o := mcp.Options{Version: version, Hosts: []string{u.Host}, Logger: slog.New(slog.NewTextHandler(stderr, nil))}
	if files {
		dir, err := os.OpenRoot(".")
		if err != nil {
			return fail(err)
		}
		defer dir.Close()
		o.ReadLockfile = func(name string) ([]byte, error) { return readBelow(dir, name) }
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := mcp.New(o).ServeStdio(ctx, stdin, stdout, remoteAPI{c}); err != nil {
		return fail(err)
	}
	return 0
}

// readBelow reads the lockfile name below dir, which no link leads out of.
func readBelow(dir *os.Root, name string) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, errors.New("the path must be relative, and below the working directory")
	}
	// Before it is opened: a pipe would block.
	if fi, err := dir.Stat(name); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, lockfile.MaxBytes+1)) // One more, which lockfile.Read refuses.
}

// remoteAPI is the API of a server over the network.
type remoteAPI struct{ c *client.Client }

// Do implements mcp.API. Every request only asks, so it is repeated when the
// server is busy.
func (a remoteAPI) Do(ctx context.Context, r mcp.Request) ([]byte, error) {
	var out []byte
	err := a.c.Do(ctx, client.Call{Method: r.Method, Path: r.Path, Query: r.Query, Body: r.Body, Repeat: true, Timeout: mcp.ToolTimeout, MaxBytes: mcp.MaxAnswerBytes}, &out)
	if se, ok := errors.AsType[*client.StatusError](err); ok {
		return nil, &mcp.APIError{Status: se.Status, Code: se.Code, Message: se.Message}
	}
	return out, err
}
