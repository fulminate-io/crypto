// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27

package ssh

import (
	"crypto/mldsa"
	"errors"
	"reflect"
	"unsafe"
)

// errMLDSAPrivateKeyLayout is returned by ZeroMLDSAPrivateKey when the key is
// nil or mldsa.PrivateKey holds a pointer.
var errMLDSAPrivateKeyLayout = errors.New("ssh: mldsa.PrivateKey is not a pointer-free value, so it cannot be cleared")

// ZeroMLDSAPrivateKey overwrites sk with zeros across the whole size of
// mldsa.PrivateKey, seed and expanded values included. A Signer built from sk
// holds the same pointer, so it signs nothing afterwards. It writes nothing and
// returns an error when sk is nil or mldsa.PrivateKey holds a pointer, slice,
// map, string, interface, channel or function.
func ZeroMLDSAPrivateKey(sk *mldsa.PrivateKey) error {
	t := reflect.TypeFor[mldsa.PrivateKey]()
	if sk == nil || !pointerFree(t) {
		return errMLDSAPrivateKeyLayout
	}
	clear(unsafe.Slice((*byte)(unsafe.Pointer(sk)), t.Size()))
	return nil
}
