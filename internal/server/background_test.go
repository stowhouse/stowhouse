package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestBackgroundPool: a few pieces of work run at a time, a bounded number
// waits, and closing ends what runs and drops the rest.
func TestBackgroundPool(t *testing.T) {
	p := newBackgroundPool()
	started, ended := make(chan struct{}, maxBackgroundWaiting), atomic.Int32{}
	block := func(ctx context.Context) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no deadline")
		}
		started <- struct{}{}
		<-ctx.Done()
		ended.Add(1)
	}
	for range maxBackgroundWorkers {
		if !p.Go(block) {
			t.Fatal("refused")
		}
		<-started
	}
	for range maxBackgroundWaiting {
		if !p.Go(block) {
			t.Fatal("refused before the queue was full")
		}
	}
	if p.Go(block) {
		t.Error("the queue has no bound")
	}
	done := make(chan struct{})
	go func() { p.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("close waits for what runs without ending it")
	}
	if n := ended.Load(); n != maxBackgroundWorkers {
		t.Errorf("%d pieces ran, want %d", n, maxBackgroundWorkers)
	}
	if p.Go(block) {
		t.Error("taken after close")
	}
	p.close() // Again is fine.

	p = newBackgroundPool()
	defer p.close()
	ran := make(chan struct{})
	for range 2 { // The second finds a worker again after the first is done.
		if !p.Go(func(context.Context) { ran <- struct{}{} }) {
			t.Fatal("refused")
		}
		<-ran
	}
}
