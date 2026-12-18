# golang.org/x/crypto with mlkem1024-sha384

This repository (`github.com/fulminate-io/crypto`) is a patched fork of
`golang.org/x/crypto` at `v0.58.1-0.20261009181718-2f1f834330b2` with
`PATCH.diff` applied. Its `go.mod` keeps `module golang.org/x/crypto` so
consumers can pull it via a `replace` directive:

```go
replace golang.org/x/crypto => github.com/fulminate-io/crypto v0.58.1-fulminate.1
```

`PATCH.diff` changes package `ssh` only:

- `KeyExchangeMLKEM1024SHA384` (`"mlkem1024-sha384"`,
  `draft-becker-cnsa2-ssh-profile-07` Appendix A.1) in `common.go`'s constants
  and `supportedKexAlgos`, registered in `kex.go`, implemented in
  `mlkem1024.go`. The client sends `SSH_MSG_DISCONNECT` with
  `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` when the server's ciphertext has the
  wrong length or does not decapsulate, takes a new decapsulation key from
  `mlkem.GenerateKey1024` for every exchange and reads nothing from the reader
  `Client` is passed, overwrites the decapsulation key with zeros once
  decapsulation returns or the exchange fails, and clears its copy of `K_PQ`
  once `K_PQ` is written into `K`; the server clears its copy of `K_PQ` once
  it is written into `K`.
- `ZeroMLDSAPrivateKey` in `mldsa_zero.go`: overwrites a `crypto/mldsa`
  `PrivateKey`'s bytes with zeros, so it and every `Signer` built from it
  refuse to sign, and returns an error for a nil key or when the type holds a
  pointer.
- `Config.EmptyMACs` in `common.go`: `SetDefaults` leaves an empty `MACs`
  empty, so the `KEXINIT` carries empty MAC lists; `NewClientConn` and
  `NewServerConn` refuse a `Config` that sets `EmptyMACs` and a non-empty
  `MACs`.
- `Config.RekeyInterval` in `common.go`: when positive, `handshake.go`'s
  `kexLoop` starts a new key exchange once that long has passed since the last
  one completed.
- The shared secret `K`: overwritten with zeros in `handshake.go` once
  `prepareKeyChange` has derived the keys from it, whether or not it succeeded;
  and by one deferred clear on every error return after `K` is built, in
  `handshake.go`'s `client()` (an unparseable or wrongly signed host key, a
  refused host key) and in `mlkem1024.go`'s `mlkem1024Client` and `Server`.
- `mlkem1024_test.go`, `mldsa_zero_test.go`, `kexsecret_test.go`, and
  `kexsecret_linux_test.go`: tests covering the above.

To take a newer upstream version: replace every file here except `.github/`,
`PATCH.diff`, and `PATCH.md` with that upstream version's files, apply
`PATCH.diff` (`patch -p1`), run `go test ./ssh`, and tag a new
`v<upstream>-fulminate.<n>` release.

External pull requests and issues are not accepted on this repository.
