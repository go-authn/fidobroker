// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-authn/fido"
)

func pipePair() (net.Conn, net.Conn) { return net.Pipe() }

// device is a fake authenticator: a broker Server whose backend is the fake, so
// fido.Open gets a real CTAPHID conversation to talk to. Each Open call connects
// to it afresh.
type device struct {
	r     *running
	opens atomic.Int32
	mu    sync.Mutex
	conns []net.Conn
}

func newDevice(t *testing.T) (*device, *KeyBackend) {
	d := &device{r: start(t, nil)}
	kb := &KeyBackend{Open: func(ctx context.Context) (*fido.Key, error) {
		d.opens.Add(1)
		c := d.r.l.dial(5 * time.Second)
		if c == nil {
			return nil, errors.New("device unreachable")
		}
		d.mu.Lock()
		d.conns = append(d.conns, c)
		d.mu.Unlock()
		return fido.Open(ctx, NewClient(c, "device").Transport())
	}}
	t.Cleanup(func() { kb.Close() })
	return d, kb
}

func (d *device) kill() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		c.Close()
	}
}

func TestKeyBackendOpensLazilyAndReuses(t *testing.T) {
	d, kb := newDevice(t)
	if d.opens.Load() != 0 {
		t.Fatal("opened before use")
	}
	d.r.be.fn = func(_ context.Context, cmd byte, p []byte) ([]byte, error) { return []byte{0xA2}, nil }
	for i := 0; i < 3; i++ {
		out, err := kb.Do(tctx(t), CmdGetInfo, nil)
		if err != nil || len(out) != 1 || out[0] != 0xA2 {
			t.Fatalf("%x %v", out, err)
		}
	}
	if d.opens.Load() != 1 {
		t.Fatalf("opened %d times", d.opens.Load())
	}
}

func TestKeyBackendKeepsKeyAfterStatusError(t *testing.T) {
	d, kb := newDevice(t)
	d.r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		return nil, &fido.StatusError{Status: 0x2E}
	}
	_, err := kb.Do(tctx(t), CmdGetInfo, nil)
	var se *fido.StatusError
	if !errors.As(err, &se) || se.Status != 0x2E {
		t.Fatalf("%v", err)
	}
	d.r.be.fn = nil
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	if d.opens.Load() != 1 {
		t.Fatalf("a status answer made it reopen: %d", d.opens.Load())
	}
}

func TestKeyBackendReopensAfterTransportFailure(t *testing.T) {
	d, kb := newDevice(t)
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	d.kill()
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err == nil {
		t.Fatal("a dead key answered")
	} else if errors.As(err, new(*fido.StatusError)) {
		t.Fatalf("a dead connection is not a status: %v", err)
	}
	// The next request opens a new handle.
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	if d.opens.Load() != 2 {
		t.Fatalf("opens = %d", d.opens.Load())
	}
}

func TestKeyBackendReopensAfterCancelledWait(t *testing.T) {
	d, kb := newDevice(t)
	entered := make(chan struct{}, 4)
	d.r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := kb.Do(ctx, CmdGetInfo, nil); err == nil {
		t.Fatal("no error")
	}
	<-entered
	d.r.be.mu.Lock()
	d.r.be.fn = nil
	d.r.be.mu.Unlock()
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	if d.opens.Load() != 2 {
		t.Fatalf("opens = %d", d.opens.Load())
	}
}

func TestKeyBackendOpenFailureIsRetried(t *testing.T) {
	var n int
	boom := errors.New("no key plugged in")
	kb := &KeyBackend{Open: func(context.Context) (*fido.Key, error) {
		n++
		return nil, boom
	}}
	for i := 1; i <= 2; i++ {
		if _, err := kb.Do(tctx(t), CmdGetInfo, nil); !errors.Is(err, boom) {
			t.Fatalf("%v", err)
		}
		if n != i {
			t.Fatalf("Open called %d times after %d requests", n, i)
		}
	}
	if err := kb.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestKeyBackendClose(t *testing.T) {
	d, kb := newDevice(t)
	if err := kb.Close(); err != nil {
		t.Fatalf("without a key: %v", err)
	}
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	if err := kb.Close(); err != nil {
		t.Fatal(err)
	}
	// After Close the next request opens again.
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
	if d.opens.Load() != 2 {
		t.Fatalf("opens = %d", d.opens.Load())
	}
}

func TestKeyBackendSerialises(t *testing.T) {
	d, kb := newDevice(t)
	var cur, peak atomic.Int32
	d.r.be.fn = func(context.Context, byte, []byte) ([]byte, error) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		cur.Add(-1)
		return nil, nil
	}
	ctx := tctx(t) // one deadline for all: they queue behind one another
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := kb.Do(ctx, CmdGetInfo, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if peak.Load() != 1 {
		t.Fatalf("%d requests were at the key at once", peak.Load())
	}
	if d.opens.Load() != 1 {
		t.Fatalf("opens = %d", d.opens.Load())
	}
}

func TestKeyBackendWaitHonoursContext(t *testing.T) {
	d, kb := newDevice(t)
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	d.r.be.fn = func(ctx context.Context, cmd byte, p []byte) ([]byte, error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil
	}
	first := make(chan error, 1)
	go func() {
		_, err := kb.Do(tctx(t), CmdGetInfo, nil)
		first <- err
	}()
	<-entered // the first request holds the key

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := kb.Do(ctx, CmdGetInfo, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting request: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a request waiting for the key ignored its context")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first request: %v", err)
	}
	// The key is free again.
	if _, err := kb.Do(tctx(t), CmdGetInfo, nil); err != nil {
		t.Fatal(err)
	}
}

// KeyBackend is the Server's Backend in the daemon.
var _ Backend = (*KeyBackend)(nil)
