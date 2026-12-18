// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	"crypto/mlkem"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"reflect"
	"unsafe"
)

// disconnectKeyExchangeFailed is SSH_DISCONNECT_KEY_EXCHANGE_FAILED of RFC 4250,
// Section 4.2.2.
const disconnectKeyExchangeFailed = 3

// mlkem1024sha384 implements the mlkem1024-sha384 key exchange method of
// draft-becker-cnsa2-ssh-profile-07, Appendix A.1: the client sends its
// ML-KEM-1024 encapsulation key in SSH_MSG_KEX_KEM_INIT (30), the server
// answers SSH_MSG_KEX_KEM_REPLY (31) with its host key, the ML-KEM-1024
// ciphertext and the signature of H, and the exchange hash H is SHA-384 over
// V_C, V_S, I_C, I_S, K_S, C_INIT, S_REPLY and K_PQ. The two messages have the
// layout of SSH_MSG_KEX_ECDH_INIT and SSH_MSG_KEX_ECDH_REPLY.
//
// K_PQ enters H and the key derivation as an SSH string.
//
// The client generates a new decapsulation key for every exchange with
// mlkem.GenerateKey1024, which samples its randomness inside crypto/mlkem; the
// reader passed to Client is not read. mlkem1024Client runs the exchange and
// overwrites the decapsulation key with zeros before it returns. Each end takes
// K from mlkem1024SharedSecret, which clears that end's copy of K_PQ.
type mlkem1024sha384 struct{}

func (kex *mlkem1024sha384) Client(c packetConn, _ io.Reader, magics *handshakeMagics) (*kexResult, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	return mlkem1024Client(c, dk, magics)
}

// mlkem1024Client runs the client's side of the exchange with dk and
// overwrites dk with zeros before it returns, whether the exchange succeeded or
// failed. K is taken from mlkem1024SharedSecret and overwritten with zeros when
// it returns an error.
func mlkem1024Client(c packetConn, dk *mlkem.DecapsulationKey1024, magics *handshakeMagics) (result *kexResult, err error) {
	kPQ, cInit, reply, err := mlkem1024ClientExchange(c, dk)
	var K []byte
	if err == nil {
		K = mlkem1024SharedSecret(kPQ)
	}
	defer func() {
		if err != nil {
			clear(K)
		}
	}()
	if zerr := zeroDecapsulationKey(dk); zerr != nil {
		return nil, zerr
	}
	if err != nil {
		return nil, err
	}

	h := sha512.New384()
	magics.write(h)
	writeString(h, reply.HostKey)
	writeString(h, cInit)
	writeString(h, reply.EphemeralPubKey)
	h.Write(K)

	return &kexResult{
		H:         h.Sum(nil),
		K:         K,
		HostKey:   reply.HostKey,
		Signature: reply.Signature,
		Hash:      crypto.SHA384,
	}, nil
}

// mlkem1024SharedSecret returns kPQ encoded as an SSH string, the form K takes
// in H and in the key derivation, and overwrites kPQ with zeros.
func mlkem1024SharedSecret(kPQ []byte) []byte {
	K := make([]byte, stringLength(len(kPQ)))
	marshalString(K, kPQ)
	clear(kPQ)
	return K
}

// errMLKEM1024CiphertextLength is returned by the client when the server's
// reply carries a ciphertext that is not mlkem.CiphertextSize1024 bytes.
var errMLKEM1024CiphertextLength = errors.New("ssh: peer's mlkem1024 ciphertext has wrong length")

// mlkem1024ClientExchange sends dk's encapsulation key, reads the server's
// reply and decapsulates its ciphertext with dk, returning K_PQ, the
// encapsulation key bytes sent and the reply. A ciphertext of the wrong length
// or one decapsulation refuses is answered with a disconnect message carrying
// the key-exchange-failed reason before the error is returned.
func mlkem1024ClientExchange(c packetConn, dk *mlkem.DecapsulationKey1024) (kPQ, cInit []byte, reply kexECDHReplyMsg, err error) {
	cInit = dk.EncapsulationKey().Bytes()
	if err = c.writePacket(Marshal(&kexECDHInitMsg{cInit})); err != nil {
		return nil, nil, reply, err
	}
	packet, err := c.readPacket()
	if err != nil {
		return nil, nil, reply, err
	}
	if err = Unmarshal(packet, &reply); err != nil {
		return nil, nil, reply, err
	}
	if len(reply.EphemeralPubKey) != mlkem.CiphertextSize1024 {
		return nil, nil, reply, mlkem1024Abort(c, errMLKEM1024CiphertextLength)
	}
	kPQ, err = dk.Decapsulate(reply.EphemeralPubKey)
	if err != nil {
		return nil, nil, reply, mlkem1024Abort(c, fmt.Errorf("ssh: peer's mlkem1024 ciphertext is not valid: %w", err))
	}
	return kPQ, cInit, reply, nil
}

// mlkem1024Abort writes a disconnect message with the key-exchange-failed
// reason and the text of cause, and returns cause, joined with the write's
// error when the write fails.
func mlkem1024Abort(c packetConn, cause error) error {
	msg := &disconnectMsg{Reason: disconnectKeyExchangeFailed, Message: cause.Error()}
	if werr := c.writePacket(Marshal(msg)); werr != nil {
		return errors.Join(cause, fmt.Errorf("ssh: send disconnect: %w", werr))
	}
	return cause
}

// Server runs the server's side of the exchange. K is taken from
// mlkem1024SharedSecret and overwritten with zeros when Server returns an error.
func (kex *mlkem1024sha384) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (result *kexResult, err error) {
	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var kexInit kexECDHInitMsg
	if err = Unmarshal(packet, &kexInit); err != nil {
		return nil, err
	}
	if len(kexInit.ClientPubKey) != mlkem.EncapsulationKeySize1024 {
		return nil, errors.New("ssh: peer's mlkem1024 encapsulation key has wrong length")
	}
	ek, err := mlkem.NewEncapsulationKey1024(kexInit.ClientPubKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's mlkem1024 encapsulation key is not valid: %w", err)
	}
	kPQ, ciphertext := ek.Encapsulate()
	K := mlkem1024SharedSecret(kPQ)
	defer func() {
		if err != nil {
			clear(K)
		}
	}()

	hostKeyBytes := priv.PublicKey().Marshal()

	h := sha512.New384()
	magics.write(h)
	writeString(h, hostKeyBytes)
	writeString(h, kexInit.ClientPubKey)
	writeString(h, ciphertext)
	h.Write(K)

	H := h.Sum(nil)

	sig, err := signAndMarshal(priv, rand, H, algo)
	if err != nil {
		return nil, err
	}

	reply := kexECDHReplyMsg{
		EphemeralPubKey: ciphertext,
		HostKey:         hostKeyBytes,
		Signature:       sig,
	}
	if err := c.writePacket(Marshal(&reply)); err != nil {
		return nil, err
	}
	return &kexResult{
		H:         H,
		K:         K,
		HostKey:   hostKeyBytes,
		Signature: sig,
		Hash:      crypto.SHA384,
	}, nil
}

// errDecapsulationKeyLayout is returned by zeroDecapsulationKey when
// mlkem.DecapsulationKey1024 is not one pointer to a value that holds no
// pointer.
var errDecapsulationKeyLayout = errors.New("ssh: mlkem.DecapsulationKey1024 is not one pointer to a pointer-free value, so its private key cannot be cleared")

// zeroDecapsulationKey overwrites the value dk's one pointer field points to
// with zeros, across the whole size of that value's type. It writes nothing
// and returns errDecapsulationKeyLayout when dk's type is not a struct of
// exactly one pointer field whose pointee type holds no pointer, slice, map,
// string, interface, channel or function, or when that pointer is nil.
func zeroDecapsulationKey(dk *mlkem.DecapsulationKey1024) error {
	v := reflect.ValueOf(dk).Elem()
	if v.Kind() != reflect.Struct || v.NumField() != 1 {
		return errDecapsulationKeyLayout
	}
	f := v.Field(0)
	if f.Kind() != reflect.Pointer || f.IsNil() || !pointerFree(f.Type().Elem()) {
		return errDecapsulationKeyLayout
	}
	clear(unsafe.Slice((*byte)(f.UnsafePointer()), f.Type().Elem().Size()))
	return nil
}

// pointerFree reports whether a value of type t holds only booleans, numbers
// and arrays and structs of them.
func pointerFree(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return true
	case reflect.Array:
		return pointerFree(t.Elem())
	case reflect.Struct:
		for f := range t.Fields() {
			if !pointerFree(f.Type) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
