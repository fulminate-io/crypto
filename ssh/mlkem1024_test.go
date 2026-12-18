// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
)

// mlkem1024Ends is the outcome of one handshake between a client and a server
// over a loopback TCP connection.
type mlkem1024Ends struct {
	client, server       endAlgorithms
	clientErr, serverErr error
	// clientWrote and serverWrote are the bytes each end wrote, from its
	// version line on.
	clientWrote, serverWrote *bytes.Buffer
}

// endAlgorithms is what one end of a connection negotiated: the key
// exchange, and the cipher and MAC it reads with and writes with.
type endAlgorithms struct {
	kex     string
	ciphers [2]string
	macs    [2]string
}

// writeRecorder copies every byte written to the connection into wrote.
type writeRecorder struct {
	net.Conn
	mu    sync.Mutex
	wrote *bytes.Buffer
}

func (w *writeRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.wrote.Write(p)
	w.mu.Unlock()
	return w.Conn.Write(p)
}

// handshakeMLKEM1024 runs one handshake between clientConf and serverConf over
// a loopback TCP connection and returns what each end negotiated or the error
// each returned.
func handshakeMLKEM1024(t *testing.T, clientConf Config, serverConf Config) mlkem1024Ends {
	t.Helper()
	c, s, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	ends := mlkem1024Ends{clientWrote: &bytes.Buffer{}, serverWrote: &bytes.Buffer{}}
	cw := &writeRecorder{Conn: c, wrote: ends.clientWrote}
	sw := &writeRecorder{Conn: s, wrote: ends.serverWrote}

	sc := &ServerConfig{Config: serverConf, NoClientAuth: true}
	sc.AddHostKey(testSigners["ecdsa"])
	cc := &ClientConfig{Config: clientConf, User: "u", HostKeyCallback: InsecureIgnoreHostKey()}

	var wg sync.WaitGroup
	wg.Go(func() {
		conn, chans, reqs, err := NewServerConn(sw, sc)
		ends.serverErr = err
		if err != nil {
			return
		}
		ends.server = negotiatedOf(conn.Conn)
		go DiscardRequests(reqs)
		go func() {
			for nc := range chans {
				_ = nc.Reject(Prohibited, "none")
			}
		}()
		_ = conn.Wait()
	})
	conn, chans, reqs, err := NewClientConn(cw, "loopback", cc)
	ends.clientErr = err
	if err != nil {
		_ = c.Close()
		_ = s.Close()
		wg.Wait()
		return ends
	}
	ends.client = negotiatedOf(conn)
	_ = NewClient(conn, chans, reqs).Close()
	wg.Wait()
	return ends
}

func negotiatedOf(c Conn) endAlgorithms {
	a := c.(AlgorithmsConnMetadata).Algorithms()
	return endAlgorithms{
		kex:     a.KeyExchange,
		ciphers: [2]string{a.Read.Cipher, a.Write.Cipher},
		macs:    [2]string{a.Read.MAC, a.Write.MAC},
	}
}

// firstKexInit parses the first binary packet in wrote, which starts with the
// version line, as a KEXINIT.
func firstKexInit(t *testing.T, wrote []byte) kexInitMsg {
	t.Helper()
	i := bytes.Index(wrote, []byte("\r\n"))
	if i < 0 {
		t.Fatalf("no version line in %d written bytes", len(wrote))
	}
	rest := wrote[i+2:]
	if len(rest) < 5 {
		t.Fatalf("no binary packet after the version line")
	}
	length := binary.BigEndian.Uint32(rest)
	padding := uint32(rest[4])
	if uint32(len(rest)) < 4+length || length < padding+1 {
		t.Fatalf("binary packet of length %d does not fit %d bytes", length, len(rest))
	}
	var msg kexInitMsg
	if err := Unmarshal(rest[5:4+length-padding], &msg); err != nil {
		t.Fatalf("first packet is not a KEXINIT: %v", err)
	}
	return msg
}

func TestMLKEM1024SHA384Handshake(t *testing.T) {
	profile := Config{KeyExchanges: []string{KeyExchangeMLKEM1024SHA384}}
	ends := handshakeMLKEM1024(t, profile, profile)
	if ends.clientErr != nil || ends.serverErr != nil {
		t.Fatalf("handshake restricted to %s: client error %v, server error %v", KeyExchangeMLKEM1024SHA384, ends.clientErr, ends.serverErr)
	}
	for _, end := range []struct {
		name string
		alg  endAlgorithms
	}{{"client", ends.client}, {"server", ends.server}} {
		if got := end.alg.kex; got != KeyExchangeMLKEM1024SHA384 {
			t.Errorf("%s negotiated key exchange %q, want %q", end.name, got, KeyExchangeMLKEM1024SHA384)
		}
	}
}

func TestMLKEM1024ClientDisconnectsOnACiphertextOfTheWrongLength(t *testing.T) {
	client, server := memPipe()
	defer client.Close()
	defer server.Close()
	var magics handshakeMagics
	done := make(chan error, 1)
	go func() {
		_, err := kexAlgoMap[KeyExchangeMLKEM1024SHA384].Client(client, rand.Reader, &magics)
		client.Close()
		done <- err
	}()

	initPacket, err := server.readPacket()
	if err != nil {
		t.Fatalf("read the client's init: %v", err)
	}
	var init kexECDHInitMsg
	if err := Unmarshal(initPacket, &init); err != nil {
		t.Fatalf("the client's first packet is not the init: %v", err)
	}
	short := kexECDHReplyMsg{
		HostKey:         testSigners["ecdsa"].PublicKey().Marshal(),
		EphemeralPubKey: make([]byte, mlkem.CiphertextSize1024-1),
		Signature:       []byte("unchecked"),
	}
	if err := server.writePacket(Marshal(&short)); err != nil {
		t.Fatalf("write the short reply: %v", err)
	}

	next, err := server.readPacket()
	if err != nil {
		t.Fatalf("read what the client sent after the short reply: %v", err)
	}
	var disc disconnectMsg
	if err := Unmarshal(next, &disc); err != nil {
		t.Fatalf("the client's packet after the short reply is not a disconnect: %v", err)
	}
	if disc.Reason != disconnectKeyExchangeFailed {
		t.Errorf("disconnect reason = %d, want %d (key exchange failed)", disc.Reason, disconnectKeyExchangeFailed)
	}
	clientErr := <-done
	if !errors.Is(clientErr, errMLKEM1024CiphertextLength) {
		t.Errorf("client error = %v, want errMLKEM1024CiphertextLength", clientErr)
	}
}

func TestAnEmptyMACListIsSentAndAPeerWithAFullListStillConnects(t *testing.T) {
	empty := Config{KeyExchanges: []string{KeyExchangeMLKEM1024SHA384}, Ciphers: []string{CipherAES256GCM}, EmptyMACs: true}
	// full leaves Ciphers and MACs at the library defaults.
	full := Config{KeyExchanges: []string{KeyExchangeMLKEM1024SHA384}}

	both := handshakeMLKEM1024(t, empty, empty)
	if both.clientErr != nil || both.serverErr != nil {
		t.Fatalf("handshake with EmptyMACs on both ends: client error %v, server error %v", both.clientErr, both.serverErr)
	}
	for _, end := range []struct {
		name  string
		wrote []byte
	}{{"client", both.clientWrote.Bytes()}, {"server", both.serverWrote.Bytes()}} {
		ki := firstKexInit(t, end.wrote)
		if len(ki.MACsClientServer) != 0 || len(ki.MACsServerClient) != 0 {
			t.Errorf("%s KEXINIT MAC lists = %q and %q, want both empty", end.name, ki.MACsClientServer, ki.MACsServerClient)
		}
	}

	for _, tc := range []struct {
		name           string
		client, server Config
	}{
		{"empty-list client, default server", empty, full},
		{"default client, empty-list server", full, empty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ends := handshakeMLKEM1024(t, tc.client, tc.server)
			if ends.clientErr != nil || ends.serverErr != nil {
				t.Fatalf("client error %v, server error %v", ends.clientErr, ends.serverErr)
			}
			for _, alg := range []endAlgorithms{ends.client, ends.server} {
				if alg.ciphers != [2]string{CipherAES256GCM, CipherAES256GCM} || alg.macs != [2]string{} {
					t.Errorf("negotiated ciphers %q and MACs %q, want %s both ways and no MAC", alg.ciphers, alg.macs, CipherAES256GCM)
				}
			}
		})
	}

	both2 := empty
	both2.MACs = []string{HMACSHA512ETM}
	conflict := handshakeMLKEM1024(t, both2, full)
	if !errors.Is(conflict.clientErr, errEmptyMACsWithMACs) {
		t.Errorf("client with EmptyMACs and MACs: error %v, want errEmptyMACsWithMACs", conflict.clientErr)
	}
	conflict = handshakeMLKEM1024(t, full, both2)
	if !errors.Is(conflict.serverErr, errEmptyMACsWithMACs) {
		t.Errorf("server with EmptyMACs and MACs: error %v, want errEmptyMACsWithMACs", conflict.serverErr)
	}

	ctr := empty
	ctr.Ciphers = []string{CipherAES256CTR}
	noMAC := handshakeMLKEM1024(t, ctr, full)
	neg, ok := errors.AsType[*AlgorithmNegotiationError](noMAC.clientErr)
	if !ok || neg.What != "client to server MAC" {
		t.Errorf("EmptyMACs with %s: client error %v, want an AlgorithmNegotiationError for the client to server MAC", CipherAES256CTR, noMAC.clientErr)
	}
}

// fixedSeed is a non-zero ML-KEM seed.
var fixedSeed = func() []byte {
	s := make([]byte, mlkem.SeedSize)
	for i := range s {
		s[i] = byte(i + 1)
	}
	return s
}()

// countingReader hands out zero bytes and counts how many it handed out.
type countingReader struct{ handed int }

func (r *countingReader) Read(p []byte) (int, error) {
	clear(p)
	r.handed += len(p)
	return len(p), nil
}

// mlkem1024Peer is the server side of one exchange: what it does after the
// client's init.
type mlkem1024Peer func(t *testing.T, s packetConn)

// fullPeer answers as the library's server does.
func fullPeer(t *testing.T, s packetConn) {
	t.Helper()
	var magics handshakeMagics
	signer := testSigners["ecdsa"].(AlgorithmSigner)
	if _, err := kexAlgoMap[KeyExchangeMLKEM1024SHA384].Server(s, rand.Reader, &magics, signer, signer.PublicKey().Type()); err != nil {
		t.Errorf("server side of the exchange: %v", err)
	}
}

// shortPeer reads the init and answers with a ciphertext one byte short.
func shortPeer(t *testing.T, s packetConn) {
	t.Helper()
	if _, err := s.readPacket(); err != nil {
		t.Errorf("read the client's init: %v", err)
		return
	}
	short := kexECDHReplyMsg{
		HostKey:         testSigners["ecdsa"].PublicKey().Marshal(),
		EphemeralPubKey: make([]byte, mlkem.CiphertextSize1024-1),
		Signature:       []byte("unchecked"),
	}
	if err := s.writePacket(Marshal(&short)); err != nil {
		t.Errorf("write the short reply: %v", err)
	}
	_, _ = s.readPacket()
}

// closingPeer reads the init and closes the connection.
func closingPeer(t *testing.T, s packetConn) {
	t.Helper()
	if _, err := s.readPacket(); err != nil {
		t.Errorf("read the client's init: %v", err)
	}
	_ = s.Close()
}

// withPeer runs peer on one end of a memPipe, calls client with the other end,
// closes the client's end when client returns, waits for peer and returns
// client's error.
func withPeer(t *testing.T, peer mlkem1024Peer, client func(c packetConn) error) error {
	t.Helper()
	c, s := memPipe()
	var wg sync.WaitGroup
	wg.Go(func() { peer(t, s) })
	err := client(c)
	_ = c.Close()
	wg.Wait()
	_ = s.Close()
	return err
}

// allZero reports whether every byte of every buffer is zero.
func allZero(bufs ...[]byte) bool {
	for _, b := range bufs {
		if !bytes.Equal(b, make([]byte, len(b))) {
			return false
		}
	}
	return true
}

func TestMLKEM1024ClientDrawsNoKeyMaterialFromTheConfigReader(t *testing.T) {
	r := &countingReader{}
	err := withPeer(t, fullPeer, func(c packetConn) error {
		var magics handshakeMagics
		_, err := kexAlgoMap[KeyExchangeMLKEM1024SHA384].Client(c, r, &magics)
		return err
	})
	if err != nil {
		t.Fatalf("the exchange: %v", err)
	}
	if r.handed != 0 {
		t.Errorf("the client's exchange read %d bytes from the reader it was passed (the handshake's Config.Rand), want none: its key comes from mlkem.GenerateKey1024", r.handed)
	}
}

func TestTheClientOverwritesItsDecapsulationKeyOnEveryPath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		peer    mlkem1024Peer
		wantErr bool
	}{
		{name: "the exchange completes", peer: fullPeer},
		{name: "the server sends a short ciphertext", peer: shortPeer, wantErr: true},
		{name: "the server closes after the init", peer: closingPeer, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dk, err := mlkem.NewDecapsulationKey1024(fixedSeed)
			if err != nil {
				t.Fatal(err)
			}
			ekBefore := dk.EncapsulationKey().Bytes()
			err = withPeer(t, tc.peer, func(c packetConn) error {
				var magics handshakeMagics
				_, err := mlkem1024Client(c, dk, &magics)
				return err
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("mlkem1024Client error = %v, want an error: %t", err, tc.wantErr)
			}
			if got := dk.Bytes(); !allZero(got) {
				t.Errorf("the decapsulation key's seed after the exchange is %x, want %d zero bytes", got, mlkem.SeedSize)
			}
			if bytes.Equal(dk.EncapsulationKey().Bytes(), ekBefore) {
				t.Error("the decapsulation key's encapsulation key is unchanged after the exchange, so its expanded values were not overwritten")
			}
		})
	}
}

func TestMLKEM1024SharedSecretClearsKPQ(t *testing.T) {
	kPQ := make([]byte, mlkem.SharedKeySize)
	for i := range kPQ {
		kPQ[i] = byte(i + 1)
	}
	want := make([]byte, stringLength(len(kPQ)))
	marshalString(want, kPQ)

	K := mlkem1024SharedSecret(kPQ)
	if !bytes.Equal(K, want) {
		t.Errorf("K = %x, want K_PQ as an SSH string %x", K, want)
	}
	if !allZero(kPQ) {
		t.Errorf("K_PQ after mlkem1024SharedSecret is %x, want zeros", kPQ)
	}
}

// forbiddenKinds are the kinds a value overwritten with zeros must not hold.
var forbiddenKinds = map[reflect.Kind]bool{
	reflect.Pointer: true, reflect.UnsafePointer: true, reflect.Slice: true, reflect.Map: true,
	reflect.String: true, reflect.Interface: true, reflect.Chan: true, reflect.Func: true,
}

// holdsForbidden returns the path of the first field of t whose kind is in
// forbiddenKinds, or "" when there is none.
func holdsForbidden(t reflect.Type, path string) string {
	if forbiddenKinds[t.Kind()] {
		return path + " (" + t.Kind().String() + ")"
	}
	switch t.Kind() {
	case reflect.Array:
		return holdsForbidden(t.Elem(), path+"[]")
	case reflect.Struct:
		for f := range t.Fields() {
			if p := holdsForbidden(f.Type, path+"."+f.Name); p != "" {
				return p
			}
		}
	}
	return ""
}

func TestTheDecapsulationKeyIsOnePointerToAPointerFreeValue(t *testing.T) {
	typ := reflect.TypeFor[mlkem.DecapsulationKey1024]()
	if typ.Kind() != reflect.Struct || typ.NumField() != 1 {
		t.Fatalf("%v is a %v of %d fields, want a struct of one pointer field", typ, typ.Kind(), typ.NumField())
	}
	field := typ.Field(0)
	if field.Type.Kind() != reflect.Pointer {
		t.Fatalf("%v's one field %s is a %v, want a pointer", typ, field.Name, field.Type.Kind())
	}
	if p := holdsForbidden(field.Type.Elem(), field.Type.Elem().String()); p != "" {
		t.Fatalf("%v's pointee holds %s, which zeroing its bytes would corrupt or miss", typ, p)
	}
}
