# Pinned PIA trust anchors

piavpn trusts PIA's infrastructure only through these two public files, embedded in the binary.

| File | What it verifies | Source |
|---|---|---|
| `ca.rsa.4096.crt` | the TLS certificate of each WireGuard server's API (`addKey` on port 1337) | `ca.rsa.4096.crt` in [pia-foss/manual-connections](https://github.com/pia-foss/manual-connections) (MIT) |
| `regions-pubkey.pem` | the RSA-SHA256 signature on the server list | `defaultRegionsListPublicKey` in `daemon/src/environment.cpp` of [pia-foss/desktop](https://github.com/pia-foss/desktop) (GPL-3.0) |

Both belong to Private Internet Access, Inc. and are published by them for clients to use.

`SHA256SUMS` pins their contents; `go test ./assets` checks it, and also pins the CA's
fingerprint and expiry, so a changed file cannot slip in unnoticed.

## Replacing them
Only if PIA publishes new ones (the CA expires on 2034-04-12):
1. download the new file from the source above, and check it against a second source (for
   example PIA's official client);
2. verify the live server list with the new key:
   `go test -tags live ./internal/pia`;
3. update `SHA256SUMS` (`sha256sum ca.rsa.4096.crt regions-pubkey.pem > SHA256SUMS`) and the
   pins in `assets_test.go`, and explain the change in the pull request.
