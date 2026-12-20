// Copyright (c) the go-authn authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package fidobroker

import (
	"context"
	"errors"
	"sync"

	"github.com/go-authn/fido"
)

// Backend carries one policy-approved CTAP2 request to an authenticator.
//
// Do returns the response data on success. When the authenticator answers with
// an error status it returns a *[fido.StatusError]; any other error means the
// broker could not talk to the key and is reported to the client as
// [StatusBroker].
type Backend interface {
	Do(ctx context.Context, cmd byte, params []byte) ([]byte, error)
}

// KeyBackend is a [Backend] on a real authenticator.
//
// It opens the key lazily, on the first request, so a daemon can start before a
// key is plugged in, and it reopens after any failure that is not the key's own
// answer, so an unplugged key does not leave a dead handle behind. Requests are
// serialised: the key talks to one program at a time, and the broker does not
// pretend otherwise.
type KeyBackend struct {
	// Open finds and opens the key. The daemon passes the operating system's
	// own (go-mswin/fido, go-macos/fido or go-gnulinux/fido Open).
	Open func(ctx context.Context) (*fido.Key, error)

	once sync.Once
	slot chan struct{} // one token: whoever holds it owns key
	key  *fido.Key
}

// lock takes the key, or gives up when ctx ends first.
func (b *KeyBackend) lock(ctx context.Context) error {
	b.once.Do(func() { b.slot = make(chan struct{}, 1) })
	select {
	case b.slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *KeyBackend) unlock() { <-b.slot }

// Do implements [Backend]. A request waiting for the key gives up with the
// context's error when ctx ends.
func (b *KeyBackend) Do(ctx context.Context, cmd byte, params []byte) ([]byte, error) {
	if err := b.lock(ctx); err != nil {
		return nil, err
	}
	defer b.unlock()
	if b.key == nil {
		k, err := b.Open(ctx)
		if err != nil {
			return nil, err
		}
		b.key = k
	}
	out, err := b.key.CBOR(ctx, cmd, params)
	if err != nil {
		var se *fido.StatusError
		if !errors.As(err, &se) {
			// A transport failure, a timeout, a cancelled wait: the key may be
			// gone or still waiting for a touch for a request nobody wants.
			// Dropping the handle is the only way to a clean channel.
			b.key.Close()
			b.key = nil
		}
		return nil, err
	}
	return out, nil
}

// Close releases the key, if one is open.
func (b *KeyBackend) Close() error {
	b.once.Do(func() { b.slot = make(chan struct{}, 1) })
	b.slot <- struct{}{}
	defer b.unlock()
	if b.key == nil {
		return nil
	}
	err := b.key.Close()
	b.key = nil
	return err
}
