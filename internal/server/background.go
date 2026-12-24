package server

import (
	"context"
	"sync"
	"time"
)

// Bounds on what repositories do in the background (ADR 0131).
const (
	maxBackgroundWorkers = 2
	// maxBackgroundWaiting bounds what waits; more is dropped.
	maxBackgroundWaiting = 256
	// backgroundTimeout is how long one piece of work may take.
	backgroundTimeout = 2 * time.Minute
)

// backgroundPool is the server's format.Background.
type backgroundPool struct {
	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup

	mu      sync.Mutex
	waiting []func(context.Context)
	workers int
	closed  bool
}

func newBackgroundPool() *backgroundPool {
	ctx, stop := context.WithCancel(context.Background())
	return &backgroundPool{ctx: ctx, stop: stop}
}

// Go implements format.Background.
func (p *backgroundPool) Go(fn func(context.Context)) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.waiting) >= maxBackgroundWaiting {
		return false
	}
	p.waiting = append(p.waiting, fn)
	if p.workers < maxBackgroundWorkers {
		p.workers++
		p.wg.Go(p.work)
	}
	return true
}

// work runs what waits until nothing does.
func (p *backgroundPool) work() {
	for {
		p.mu.Lock()
		if len(p.waiting) == 0 || p.closed {
			p.workers--
			p.mu.Unlock()
			return
		}
		fn := p.waiting[0]
		p.waiting[0] = nil
		p.waiting = p.waiting[1:]
		p.mu.Unlock()
		ctx, cancel := context.WithTimeout(p.ctx, backgroundTimeout)
		fn(ctx)
		cancel()
	}
}

// close drops what waits, ends what runs and blocks until it has.
func (p *backgroundPool) close() {
	p.mu.Lock()
	p.closed = true
	p.waiting = nil
	p.mu.Unlock()
	p.stop()
	p.wg.Wait()
}
