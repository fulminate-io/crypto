// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// recordedKexName is a key exchange this file registers: mlkem1024-sha384,
// with the result each end's exchange returns kept in kexResults.
const recordedKexName = "mlkem1024-sha384-recorded@golang.org"

type recordedKex struct{ mlkem1024sha384 }

// kexResults holds every result the recorded key exchange returned, by end.
var kexResults struct {
	sync.Mutex
	client, server []*kexResult
}

func init() { kexAlgoMap[recordedKexName] = &recordedKex{} }

func (k *recordedKex) Client(c packetConn, rand io.Reader, magics *handshakeMagics) (*kexResult, error) {
	r, err := k.mlkem1024sha384.Client(c, rand, magics)
	if r != nil {
		kexResults.Lock()
		kexResults.client = append(kexResults.client, r)
		kexResults.Unlock()
	}
	return r, err
}

func (k *recordedKex) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	r, err := k.mlkem1024sha384.Server(c, rand, magics, priv, algo)
	if r != nil {
		kexResults.Lock()
		kexResults.server = append(kexResults.server, r)
		kexResults.Unlock()
	}
	return r, err
}

// takeKexResults returns the results recorded since the last call and forgets
// them.
func takeKexResults() (client, server []*kexResult) {
	kexResults.Lock()
	defer kexResults.Unlock()
	client, server = kexResults.client, kexResults.server
	kexResults.client, kexResults.server = nil, nil
	return client, server
}

// failingPrepare is a transport whose prepareKeyChange fails.
type failingPrepare struct{ keyingTransport }

var errPrepareRefused = errors.New("prepareKeyChange refused by the test")

func (failingPrepare) prepareKeyChange(*NegotiatedAlgorithms, *kexResult) error {
	return errPrepareRefused
}

// recordedKexPair runs the first key exchange between a client configured by
// cc and a server, both restricted to the recorded key exchange, over a
// loopback TCP connection, and returns each end's waitSession error. When
// failServerPrepare is set the server's prepareKeyChange fails.
func recordedKexPair(t *testing.T, cc *ClientConfig, failServerPrepare bool) (clientErr, serverErr error) {
	t.Helper()
	takeKexResults()
	a, b, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	var trC, trS keyingTransport = newTransport(a, rand.Reader, true), newTransport(b, rand.Reader, false)
	if failServerPrepare {
		trS = failingPrepare{trS}
	}
	cc.KeyExchanges = []string{recordedKexName}
	cc.SetDefaults()
	v := []byte("version")
	client := newClientTransport(trC, v, v, cc, "addr", a.RemoteAddr())
	sc := &ServerConfig{Config: Config{KeyExchanges: []string{recordedKexName}}}
	sc.AddHostKey(testSigners["ecdsa"])
	sc.SetDefaults()
	server := newServerTransport(trS, v, v, sc)
	serverErr = server.waitSession()
	clientErr = client.waitSession()
	_ = client.Close()
	_ = server.Close()
	return clientErr, serverErr
}

// requireKCleared fails t unless results holds want results and each one's K
// is non-empty and all zero bytes.
func requireKCleared(t *testing.T, end string, results []*kexResult, want int) {
	t.Helper()
	if len(results) != want {
		t.Fatalf("the %s's key exchange returned %d results, want %d", end, len(results), want)
	}
	for i, r := range results {
		if len(r.K) == 0 {
			t.Fatalf("the %s's result %d holds no K", end, i)
		}
		if !allZero(r.K) {
			t.Errorf("the %s's shared secret K of exchange %d is still readable after the key exchange ended", end, i)
		}
	}
}

func TestTheSharedSecretIsClearedOnceTheKeysAreDerived(t *testing.T) {
	clientErr, serverErr := recordedKexPair(t, &ClientConfig{HostKeyCallback: InsecureIgnoreHostKey()}, false)
	if clientErr != nil {
		t.Fatalf("client handshake: %v", clientErr)
	}
	if serverErr != nil {
		t.Fatalf("server handshake: %v", serverErr)
	}
	client, server := takeKexResults()
	requireKCleared(t, "client", client, 1)
	requireKCleared(t, "server", server, 1)
}

func TestTheSharedSecretIsClearedWhenTheHostKeyIsRefused(t *testing.T) {
	refused := errors.New("host key refused by the test")
	cc := &ClientConfig{HostKeyCallback: func(string, net.Addr, PublicKey) error { return refused }}
	clientErr, _ := recordedKexPair(t, cc, false)
	if !errors.Is(clientErr, refused) {
		t.Fatalf("client handshake error = %v, want the host key callback's refusal", clientErr)
	}
	client, _ := takeKexResults()
	requireKCleared(t, "client", client, 1)
}

func TestTheSharedSecretIsClearedWhenTheKeyChangeFails(t *testing.T) {
	_, serverErr := recordedKexPair(t, &ClientConfig{HostKeyCallback: InsecureIgnoreHostKey()}, true)
	if !errors.Is(serverErr, errPrepareRefused) {
		t.Fatalf("server handshake error = %v, want prepareKeyChange's refusal", serverErr)
	}
	_, server := takeKexResults()
	requireKCleared(t, "server", server, 1)
}

func TestAConnectionReKeysOnceRekeyIntervalHasPassed(t *testing.T) {
	checker := &syncChecker{called: make(chan int, 10)}
	clientConf := &ClientConfig{HostKeyCallback: checker.Check}
	clientConf.RekeyInterval = 50 * time.Millisecond
	trC, trS, err := handshakePair(clientConf, "addr", false)
	if err != nil {
		t.Fatalf("handshakePair: %v", err)
	}
	defer trC.Close()
	defer trS.Close()

	// The client checks the host key once per key exchange: the first, then one
	// per RekeyInterval with no packet written in between.
	deadline := time.After(10 * time.Second)
	for exchanges := range 3 {
		select {
		case <-checker.called:
		case <-deadline:
			t.Fatalf("%d key exchanges in 10s with a RekeyInterval of 50ms and no traffic, want 3", exchanges)
		}
	}
	p := []byte{msgRequestSuccess, 1}
	if err := trC.writePacket(p); err != nil {
		t.Fatalf("writePacket after the timed key exchanges: %v", err)
	}
	got, err := trS.readPacket()
	if err != nil {
		t.Fatalf("server read after the timed key exchanges: %v", err)
	}
	if got[0] != msgRequestSuccess {
		t.Fatalf("server read %v after the timed key exchanges, want the client's packet", got)
	}
}
