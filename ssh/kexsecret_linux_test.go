// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build linux

package ssh

import (
	"bufio"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// kexOneShotConn hands Server one key exchange init packet and records the
// one reply it writes; with failWrite set that write returns an error.
type kexOneShotConn struct {
	in        []byte
	written   []byte
	failWrite bool
}

func (c *kexOneShotConn) readPacket() ([]byte, error) { return c.in, nil }

func (c *kexOneShotConn) writePacket(p []byte) error {
	c.written = append([]byte(nil), p...)
	if c.failWrite {
		return errors.New("the peer is gone")
	}
	return nil
}

func (c *kexOneShotConn) Close() error { return nil }

// maskedK is the shared secret K of one Server call, held as needle, K XORed
// with mask, so the test itself holds no copy of K.
type maskedK struct{ mask, needle []byte }

// serverOnce runs mlkem1024sha384.Server against a client key it generates and
// returns that run's K masked, learned by decapsulating the ciphertext of the
// reply Server wrote, with Server's result and error.
func serverOnce(t *testing.T, failWrite bool) (maskedK, *kexResult, error) {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	c := &kexOneShotConn{in: Marshal(&kexECDHInitMsg{ClientPubKey: dk.EncapsulationKey().Bytes()}), failWrite: failWrite}
	signer := testSigners["ecdsa"].(AlgorithmSigner)
	magics := &handshakeMagics{clientVersion: []byte("SSH-2.0-c"), serverVersion: []byte("SSH-2.0-s"), clientKexInit: []byte{msgKexInit}, serverKexInit: []byte{msgKexInit}}
	res, serr := (&mlkem1024sha384{}).Server(c, rand.Reader, magics, signer, signer.PublicKey().Type())
	var reply kexECDHReplyMsg
	if err := Unmarshal(c.written, &reply); err != nil {
		t.Fatalf("unmarshal the reply Server wrote: %v", err)
	}
	kPQ, err := dk.Decapsulate(reply.EphemeralPubKey)
	if err != nil {
		t.Fatal(err)
	}
	m := maskedK{mask: make([]byte, 4+len(kPQ)), needle: make([]byte, 4+len(kPQ))}
	if _, err := rand.Read(m.mask); err != nil {
		t.Fatal(err)
	}
	k := append([]byte{0, 0, 0, byte(len(kPQ))}, kPQ...)
	for i := range m.needle {
		m.needle[i] = k[i] ^ m.mask[i]
	}
	clear(k)
	clear(kPQ)
	return m, res, serr
}

// heldAt returns every address in this process's writable mappings that holds
// K, read through /proc/self/mem into buf, whose own mapping is not read.
func (m maskedK) heldAt(t *testing.T, buf []byte) []uintptr {
	t.Helper()
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	bufAt := uint64(uintptr(unsafe.Pointer(&buf[0])))
	var found []uintptr
	n := len(m.needle)
	sc := bufio.NewScanner(strings.NewReader(string(maps)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !strings.HasPrefix(f[1], "rw") {
			continue
		}
		bounds := strings.SplitN(f[0], "-", 2)
		lo, _ := strconv.ParseUint(bounds[0], 16, 64)
		hi, _ := strconv.ParseUint(bounds[1], 16, 64)
		if bufAt >= lo && bufAt < hi {
			continue
		}
		for at := lo; at < hi; {
			want := min(uint64(len(buf)), hi-at)
			got, err := syscall.Pread(int(mem.Fd()), buf[:want], int64(at))
			if err != nil || got <= 0 {
				at += 4096
				continue
			}
			b := buf[:got]
		scan:
			for i := range len(b) - n + 1 {
				for j := range n {
					if b[i+j]^m.mask[j] != m.needle[j] {
						continue scan
					}
				}
				found = append(found, uintptr(at)+uintptr(i))
			}
			if got <= n {
				at += uint64(got)
			} else {
				at += uint64(got - n + 1)
			}
		}
	}
	return found
}

// TestOnLinuxTheServerClearsTheSharedSecretWhenItsReplyCannotBeSent: with the
// collector off, a Server whose reply write fails leaves fewer copies of its K
// in this process's writable memory than a Server whose exchange succeeds, in
// each of 10 pairs of runs. The succeeded run's copies include the K of the
// result it returned, found at that result's own address: the scan's known
// positive and the copy the failed run must not leave.
func TestOnLinuxTheServerClearsTheSharedSecretWhenItsReplyCannotBeSent(t *testing.T) {
	buf, err := syscall.Mmap(-1, 0, 1<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(buf)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	const trials = 10
	for trial := range trials {
		failed, res, serr := serverOnce(t, true)
		if serr == nil {
			t.Fatal("Server returned no error when its reply write failed")
		}
		if res != nil {
			t.Fatal("Server returned a result when its reply write failed")
		}
		left := len(failed.heldAt(t, buf))

		succeeded, res, serr := serverOnce(t, false)
		if serr != nil {
			t.Fatalf("Server: %v", serr)
		}
		hits := succeeded.heldAt(t, buf)
		at := uintptr(unsafe.Pointer(&res.K[0]))
		var atResult bool
		for _, a := range hits {
			atResult = atResult || a == at
		}
		runtime.KeepAlive(res)
		t.Logf("trial %d: the failed Server left %d copies of its K, the succeeded Server %d", trial, left, len(hits))
		if !atResult {
			t.Fatalf("CONTROL: the scan did not find the succeeded Server's K at its result's own address in trial %d", trial)
		}
		if left >= len(hits) {
			t.Errorf("trial %d: the Server whose reply write failed left %d copies of its K, not fewer than the %d a succeeded Server leaves with its result's K", trial, left, len(hits))
		}
	}
}
