// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27

package ssh

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
)

func TestZeroMLDSAPrivateKeyClearsTheKeyAndItsSigner(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSignerFromKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sign(rand.Reader, []byte("before")); err != nil {
		t.Fatalf("the signer signs nothing before the key is zeroed: %v", err)
	}

	if err := ZeroMLDSAPrivateKey(sk); err != nil {
		t.Fatalf("ZeroMLDSAPrivateKey: %v", err)
	}
	if got := sk.Bytes(); !allZero(got) || len(got) != mldsa.PrivateKeySize {
		t.Errorf("the key's seed after ZeroMLDSAPrivateKey is not %d zero bytes", mldsa.PrivateKeySize)
	}
	if _, err := sk.Sign(rand.Reader, []byte("after"), crypto.Hash(0)); err == nil {
		t.Error("the zeroed key still signs")
	}
	if _, err := signer.Sign(rand.Reader, []byte("after")); err == nil {
		t.Error("the Signer built from the zeroed key still signs")
	}
	if err := ZeroMLDSAPrivateKey(nil); !errors.Is(err, errMLDSAPrivateKeyLayout) {
		t.Errorf("ZeroMLDSAPrivateKey(nil) = %v, want errMLDSAPrivateKeyLayout", err)
	}
}

func TestTheMLDSAPrivateKeyIsAPointerFreeValue(t *testing.T) {
	typ := reflect.TypeFor[mldsa.PrivateKey]()
	if p := holdsForbidden(typ, typ.String()); p != "" {
		t.Fatalf("%v holds %s, which zeroing its bytes would corrupt or miss", typ, p)
	}
}
