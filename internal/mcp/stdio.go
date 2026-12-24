package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
)

const (
	// maxLineBytes bounds a message on stdin.
	maxLineBytes = 4 << 20
	// maxCalls is how many calls of tools run at once, and maxWaiting how
	// many more may wait.
	maxCalls   = 4
	maxWaiting = 60
	// closeGrace is how long calls may still take after stdin has ended.
	closeGrace = 10 * time.Second
)

// ServeStdio answers the messages on in, one a line, on out, until in ends
// or ctx does. The tools ask api. Nothing else is written to out.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer, api API) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &conn{s: s, api: api, out: out, calls: map[string]context.CancelFunc{}, slots: make(chan struct{}, maxCalls)}
	lines, failed := make(chan []byte), make(chan error, 1)
	go func() {
		// A read of stdin cannot be interrupted: this may outlive the call.
		failed <- eachLine(in, func(line []byte) bool {
			select {
			case lines <- line:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case line := <-lines:
			if err := c.handle(ctx, line); err != nil {
				return err
			}
		case err := <-failed:
			t := time.AfterFunc(closeGrace, cancel)
			c.wg.Wait()
			t.Stop()
			return errors.Join(err, c.err())
		}
	}
}

// eachLine calls fn with every line of in until it returns false. A line
// over maxLineBytes is passed as nil.
func eachLine(in io.Reader, fn func([]byte) bool) error {
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		var line []byte
		over, some := false, false
		for {
			part, err := r.ReadSlice('\n')
			some = some || len(part) > 0
			if over = over || len(line)+len(part) > maxLineBytes; over {
				line = nil
			} else {
				line = append(line, part...)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if err != nil {
				if some {
					fn(line)
				}
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			break
		}
		if !fn(line) {
			return nil
		}
	}
}

// conn is one client on stdin and stdout.
type conn struct {
	s   *Server
	api API
	// version is what initialize agreed on, "" before it. Only handle uses
	// it.
	version string
	slots   chan struct{}
	wg      sync.WaitGroup

	mu       sync.Mutex
	out      io.Writer
	writeErr error
	// calls are those that run or wait, by their ID.
	calls map[string]context.CancelFunc
}

func (c *conn) err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeErr
}

// send writes r as one line.
func (c *conn) send(r *response) error {
	b, err := json.Marshal(r) // Which escapes line breaks.
	if err != nil {
		b, _ = json.Marshal(answer(r.ID, nil, failf(codeInternal, "internal error")))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr == nil {
		_, c.writeErr = c.out.Write(append(b, '\n'))
	}
	return c.writeErr
}

// handle answers one line. A call of a tool is answered later, so that it
// can be cancelled.
func (c *conn) handle(ctx context.Context, line []byte) error {
	if line == nil {
		return c.send(answer(nil, nil, failf(codeInvalidRequest, "the message is larger than %d MiB", maxLineBytes>>20)))
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return nil
	}
	m, k, bad := parse(line)
	if bad != nil {
		return c.send(answer(m.ID, nil, bad))
	}
	switch k {
	case kindResponse:
		return nil
	case kindNotification:
		if m.Method == "notifications/cancelled" {
			c.cancel(m.Params)
		}
		return nil
	}
	version, bad := c.versionOf(m)
	if bad != nil {
		return c.send(answer(m.ID, nil, bad))
	}
	q := &call{message: m, version: version, api: c.api}
	if m.Method != "tools/call" {
		res, bad := c.s.answer(ctx, q)
		if bad == nil && m.Method == "initialize" {
			c.version, _ = res["protocolVersion"].(string)
		}
		return c.send(answer(m.ID, res, bad))
	}
	return c.start(ctx, q)
}

// versionOf is the protocol version m is of: the one it names, or the one
// of the handshake.
func (c *conn) versionOf(m message) (string, *rpcError) {
	meta, bad := metaOf(m.Params)
	switch {
	case bad != nil:
		return "", bad
	case meta.present:
		return meta.version, checkModern(meta, m.Params)
	case m.Method == "initialize" || m.Method == "ping":
		return handshakeVersions[0], nil
	case slices.Contains(handshakeVersions, c.version):
		return c.version, nil
	}
	return "", failf(codeInvalidParams, "_meta %q is missing, and there was no initialize", metaVersion)
}

// start runs the call of a tool.
func (c *conn) start(ctx context.Context, q *call) error {
	id := string(q.ID)
	ctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	_, dup := c.calls[id]
	full := len(c.calls) >= maxCalls+maxWaiting
	if !dup && !full {
		c.calls[id] = cancel
	}
	c.mu.Unlock()
	if dup || full {
		cancel()
		why := "there are too many calls at once; wait for some to end"
		if dup {
			why = "a request with this id is not answered yet"
		}
		return c.send(answer(q.ID, nil, failf(codeInvalidRequest, "%s", why)))
	}
	c.wg.Go(func() {
		var res object
		var bad *rpcError
		select {
		case c.slots <- struct{}{}:
			res, bad = c.s.answer(ctx, q)
			<-c.slots
		case <-ctx.Done():
		}
		c.mu.Lock()
		// One that was cancelled is not answered.
		over := ctx.Err() != nil
		delete(c.calls, id)
		c.mu.Unlock()
		cancel()
		if !over {
			_ = c.send(answer(q.ID, res, bad)) // ServeStdio returns writeErr.
		}
	})
	return nil
}

func (c *conn) cancel(params json.RawMessage) {
	var p struct {
		ID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if stop, ok := c.calls[string(p.ID)]; ok {
		stop()
	}
}
