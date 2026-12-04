[![Test](https://github.com/wrouesnel/certutils/actions/workflows/test.yml/badge.svg)](https://github.com/wrouesnel/certutils/actions/workflows/test.yml)
[![Coverage Status](https://coveralls.io/repos/github/wrouesnel/certutils/badge.svg?branch=main)](https://coveralls.io/github/wrouesnel/certutils?branch=main)
[![Go Reference](https://pkg.go.dev/badge/github.com/wrouesnel/certutils.svg)](https://pkg.go.dev/github.com/wrouesnel/certutils)
[![Go Report Card](https://goreportcard.com/badge/github.com/wrouesnel/certutils)](https://goreportcard.com/report/github.com/wrouesnel/certutils)

# certutils

This is an extracted library of common certificate functions which are useful
for implementing various bits of x509 certificate handling.

Notably it implements functions suitable for handling the basic CSR -> Certificate
flow in a way which sticks with a set of sane defaults, including parsing
certificate usages out of CSR requests.

## Key types: P-384 by default, not P-256

As of December 2026, `GeneratePrivateKey` (and so `RequestTLSCertificate` and
`RequestTLSCertificateWithUsages`) generates an ECDSA **P-384** key when it is given an empty key
type. The default is exported as `DefaultPrivateKeyType`. `PrivateKeyTypeEcp256` is still supported,
for compatibility with existing keys and systems, but we recommend against it for new keys, and
above all for certificate authorities.

Why:

- **NSA (1 December 2026).** A cybersecurity advisory urges National Security Systems to
  immediately accelerate the transition to post-quantum cryptography. Its inventory step flags
  "elliptic curves other than P-384 or P-521 for ECDH or ECDSA", and it asks for RSA 3072 or P-384
  as the base size for roots.
- **Google Chrome (3 December 2026).** From 00:00 UTC on 15 March 2027 (expected in Chrome 164),
  Chrome will stop trusting TLS certificates whose chain to its root store includes an ECDSA P-256
  CA key. Leaf keys aren't affected yet, but Chrome says it may restrict further algorithms with
  less notice than usual. It recommends P-384, or RSA of at least 3072 bits, in line with CNSA 1.0.

Neither says P-256 is broken. If you use this library:

- **To generate CA keys,** use `PrivateKeyTypeEcp384` (or the default),
  `PrivateKeyTypeEcp521` or `PrivateKeyTypeRsa3072`/`PrivateKeyTypeRsa4096`, and re-issue any CA
  that has a P-256 key. Chrome's distrust covers only chains to its own root store, but other
  clients may follow.
- **If you pass `PrivateKeyTypeEcp256` explicitly,** switch to `PrivateKeyTypeEcp384` or pass an
  empty type to follow the default.
- **Check that relying systems accept P-384.** Almost every TLS stack does, but some constrained
  or embedded clients only implement P-256.

`PrivateKeyTypeRsa3072` (string `rsa3072`) is an alias for the misspelled `PrivateKeyTypeRsa3076`
(string `rsa3076`), which is kept for compatibility. Both generate 3072-bit RSA keys.

P-384 and RSA are an interim step: neither protects against a quantum computer. The long-term
move is to post-quantum signatures such as ML-DSA.

Sources: [NSA advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF),
[Chrome Security blog](https://blog.google/security/keeping-https-connections-safe-in-chrome/),
[Chrome Root Program notice](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o).
