//go:build pigeonhole

package pigeonhole

import (
	"context"
	"errors"
	"time"
)

// The operator's side of vouchers, for `noiseshd pigeonhole voucher`:
// mint one per client, list them, revoke one. They work on the state
// directory directly, whether or not noiseshd is running; a running
// listener picks the changes up within a poll interval.

// VoucherStatus is one voucher or link of a listener.
type VoucherStatus struct {
	// Name is the operator's label, and the RemoteAddr of the client's
	// connections.
	Name string
	// Linked: the voucher was redeemed and is a link now.
	Linked bool
	// Check is a pending voucher's check digits.
	Check string
	// Created is when a pending voucher was minted.
	Created time.Time
}

// MintVoucher mints a single-use voucher for one client of the listener
// labelled listener, publishes it (one mixnet write) and records it as
// pending under name. The returned voucher is what the operator hands to
// the client, as VoucherCode or FormatVoucherCode.
func (t *Transport) MintVoucher(ctx context.Context, listener, name string) ([]byte, error) {
	if listener == "" {
		listener = DefaultListenerName
	}
	if err := validLabel(listener); err != nil {
		return nil, err
	}
	if err := validLabel(name); err != nil {
		return nil, err
	}
	for _, prefix := range []string{keyVoucherPrefix, keyLinkPrefix} {
		if _, err := t.store.Load(key(prefix, listener, name)); err == nil {
			return nil, ErrVoucherExists
		} else if !errors.Is(err, ErrNoState) {
			return nil, err
		}
	}
	p, err := t.mint(ctx, name)
	if err != nil {
		return nil, err
	}
	st, err := p.state()
	if err != nil {
		return nil, err
	}
	b, err := marshal(st)
	if err != nil {
		return nil, err
	}
	if err := t.store.Save(key(keyVoucherPrefix, listener, name), b); err != nil {
		return nil, err
	}
	return p.voucher, nil
}

// Vouchers lists a listener's pending vouchers and links, by name.
func (t *Transport) Vouchers(listener string) ([]VoucherStatus, error) {
	return ListVouchers(t.store, listener)
}

// ListVouchers is Vouchers on a store alone: it needs no kpclientd.
func ListVouchers(store StateStore, listener string) ([]VoucherStatus, error) {
	if listener == "" {
		listener = DefaultListenerName
	}
	if err := validLabel(listener); err != nil {
		return nil, err
	}
	var out []VoucherStatus
	names, err := store.List(key(keyVoucherPrefix, listener))
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		b, err := store.Load(key(keyVoucherPrefix, listener, name))
		if err != nil {
			continue
		}
		p, err := pendingFrom(name, b)
		if err != nil {
			continue
		}
		out = append(out, VoucherStatus{Name: name, Check: VoucherCheck(p.voucher), Created: p.created})
	}
	links, err := store.List(key(keyLinkPrefix, listener))
	if err != nil {
		return nil, err
	}
	for _, name := range links {
		out = append(out, VoucherStatus{Name: name, Linked: true})
	}
	return out, nil
}

// RevokeVoucher withdraws a pending voucher (its box 0 is tombstoned, one
// mixnet write, so it can no longer be redeemed) or ends a link (its
// record goes, and a running listener drops it and closes its connection).
func (t *Transport) RevokeVoucher(ctx context.Context, listener, name string) error {
	if listener == "" {
		listener = DefaultListenerName
	}
	if err := validLabel(listener); err != nil {
		return err
	}
	if err := validLabel(name); err != nil {
		return err
	}
	found := false
	vk := key(keyVoucherPrefix, listener, name)
	if b, err := t.store.Load(vk); err == nil {
		found = true
		if p, err := pendingFrom(name, b); err == nil {
			vrc := p.vwc.ReadCap()
			if err := t.ph.Tombstone(ctx, p.vwc, vrc.GetMessageBoxIndex()); err != nil {
				return err
			}
		}
		if err := t.store.Delete(vk); err != nil {
			return err
		}
	}
	lk := key(keyLinkPrefix, listener, name)
	if _, err := t.store.Load(lk); err == nil {
		found = true
		// The marker tells a running listener to drop the link, and to
		// delete the record again should a last save of its connection
		// have rewritten it.
		if err := t.store.Save(key(keyRevokedPrefix, listener, name), []byte{}); err != nil {
			return err
		}
		if err := t.store.Delete(lk); err != nil {
			return err
		}
	}
	if !found {
		return ErrUnknownVoucher
	}
	return nil
}
