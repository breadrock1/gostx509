# gostx509

Pure-Go issuance, parsing and revocation for **GOST X.509** certificates,
including **CRLs** and **PKCS#10** requests, per R 1323565.1.023-2018.

GOST primitives and certificate parsing come from
[`github.com/tarantool/go-gostcrypto`](https://github.com/tarantool/go-gostcrypto).

Development of this project initially began in a fork of the repository [github.com/nxsgrp/gostcert](https://github.com/nxsgrp/gostcert).

> **Status:** work in progress. Certificate issuance (self-signed and
> CA-issued), X.509v3 extensions, CRL creation/parsing/verification and
> PKCS#10 creation/parsing/verification are implemented. Certificate-chain
> revocation checking, CI vectors and fuzzing are planned.

## Why

There is no pure-Go GOST certificate issuer under a permissive license:
alternatives are AGPL, cgo over OpenSSL, or carry encoding defects.
`go-gostcrypto` deliberately stops at parsing and verification, so `gostx509`
covers the issuance, CRL and PKCS#10 side.

## Features

- Issue GOST X.509v3 certificates: self-signed or signed by a parent CA.
- Extensions: BasicConstraints, SubjectKeyIdentifier,
  AuthorityKeyIdentifier, KeyUsage and arbitrary extra extensions.
- Parse certificates and expose both standard and GOST-specific fields.
- Create, parse and verify X.509v2 CRLs, including AKI, CRLNumber and
  revocation reason codes.
- Create, parse and verify PKCS#10 requests, including arbitrary attributes
  and the `extensionRequest` attribute.
- Public API takes `crypto.Signer`, so PKCS#11 tokens and Rutoken stay
  outside the library.
- No cgo and no external certificate tooling.

Not implemented yet: revocation checking inside certificate-chain validation,
`Certificate.Verify` wrapper around `x509gost.Verify`, CI reference vectors and
fuzzing.

## Requirements

- Go 1.25 or newer.
- GOST R 34.10-2012 with 256- or 512-bit keys.
- Issuance and signing with GOST R 34.10-2001 are intentionally rejected.

## Install

```sh
go get github.com/breadrock1/gostx509
```

## Usage

All creation functions take an options struct. Signing requires a
`crypto.Signer`; the table below lists the main entry points.

| Function                                                                      | Purpose                                      |
|-------------------------------------------------------------------------------|----------------------------------------------|
| `gostx509.CreateCertificate(*options.CreateCertificateOptions)`               | Issue a self-signed or CA-issued certificate |
| `gostx509.ParseCertificate(der)`                                              | Parse a certificate                          |
| `gostx509.CreateCRL(*options.CreateCRLOptions)`                               | Create and sign a CRL                        |
| `gostx509.ParseCRL(der)`                                                      | Parse a CRL                                  |
| `(*gostx509.CRL).Verify(issuer)`                                              | Verify the CRL signature and issuer          |
| `(*gostx509.CRL).IsRevoked(serial)`                                           | Look up a serial number in a CRL             |
| `gostx509.CreateCertificateRequest(*options.CreateCertificateRequestOptions)` | Create and sign a PKCS#10 request            |
| `gostx509.ParseCertificateRequest(der)`                                       | Parse a PKCS#10 request                      |
| `(*gostx509.CertificateRequest).Verify()`                                     | Verify a request's self-signature            |

## Examples

Runnable examples live in `examples/`. The four newest ones generate ephemeral
GOST keys, need no external files and run from the repository root:

```sh
go run ./examples/create_certificate_chain   # self-signed CA -> leaf, AKI/SKI checks
go run ./examples/create_and_verify_crl      # CRL with reasons, Verify, IsRevoked
go run ./examples/create_and_verify_csr      # PKCS#10 with extensionRequest, Verify
go run ./examples/inspect_certificate        # standard fields, extensions, GOST fields
go run ./examples/parse_cert                 # parse gost and standard certificates
```

`inspect_certificate` accepts `-in path.der`; by default it reads the RFC 9215
reference vector.

The older `examples/create_self_signed_cert` and `examples/parse_cert` read key
and DER files relative to their own directory, so run them from there:

```sh
cd examples/create_self_signed_cert && go run .
cd examples/parse_cert && go run .
```

### Parse a certificate

```go
der, err := os.ReadFile("certificate.der")
if err != nil {
    log.Fatal(err)
}

cert, err := gostx509.ParseCertificate(der)
if err != nil {
    log.Fatal(err)
}

std := cert.StdCertificate()
fmt.Println(std.Subject.CommonName, std.SerialNumber)
fmt.Println(cert.IsGOST(), cert.GOSTAlgorithm(), cert.CurveOID())
```

### Bring your own signer

The library never owns private keys. A software signer can be built on top of
`go-gostcrypto`:

```go
type softwareSigner struct {
    curve *gostcrypto.Curve
    key   []byte // private scalar in little-endian byte order
}

// Public returns the raw public key in LE(X) || LE(Y) form.
func (s *softwareSigner) Public() crypto.PublicKey {
    pub, _ := gostcrypto.PublicKeyRawFromPrivate(s.curve, s.key)
    return pub
}

// Sign receives the digest already converted to little-endian byte order.
func (s *softwareSigner) Sign(rnd io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
    return gostcrypto.SignDigestOnCurve(s.curve, s.key, digest, rnd)
}

curve, err := gostcrypto.CurveByOID(x509gost.OIDParamTC26_256A)
if err != nil {
    log.Fatal(err)
}

priv, pub, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
if err != nil {
    log.Fatal(err)
}

signer := &softwareSigner{curve: curve, key: priv}
```

A hardware-backed `crypto.Signer` must follow the same contract: `Sign`
receives a little-endian digest, and `Public` (when used) returns
`LE(X) || LE(Y)`.

### Issue a self-signed certificate

```go
cert, err := gostx509.CreateCertificate(&options.CreateCertificateOptions{
    SerialNumber: big.NewInt(1),
    TTL:          365 * 24 * time.Hour,
    IsCA:         true,
    KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
    Subject: options.SubjectOptions{
        Information: options.SubjetInformationOptions{
            CommonName:   "Example Root CA",
            Country:      []string{"RU"},
            Organization: []string{"Example"},
        },
        PublicKeyOptions: options.SubjectPublicKeyOptions{
            CurveOID:     x509gost.OIDParamTC26_256A,
            Algorithm:    gost.AlgoR341012_256,
            RawPublicKey: pub,
        },
    },
    Issuer: options.IssuerOptions{
        RandReader:    rand.Reader,
        Signer:        signer,
        SignAlgorithm: gost.AlgoR341012_256,
    },
})
if err != nil {
    log.Fatal(err)
}

_ = cert.GetRawCertificate() // DER
```

### Issue a certificate signed by a parent

Set `Issuer.ParentCertificate`; the parent's subject becomes the issuer name,
and its `SubjectKeyId` becomes the child's AuthorityKeyIdentifier.

```go
leaf, err := gostx509.CreateCertificate(&options.CreateCertificateOptions{
    SerialNumber: big.NewInt(2),
    TTL:          90 * 24 * time.Hour,
    KeyUsage:     x509.KeyUsageDigitalSignature,
    Subject:      leafSubject, // options.SubjectOptions for the leaf key
    Issuer: options.IssuerOptions{
        RandReader:        rand.Reader,
        Signer:            signer, // the CA key
        SignAlgorithm:     gost.AlgoR341012_256,
        ParentCertificate: ca.StdCertificate(),
    },
})
```

### Create, verify and inspect a CRL

```go
reason := 1 // keyCompromise
crl, err := gostx509.CreateCRL(&options.CreateCRLOptions{
    Issuer: options.IssuerOptions{
        RandReader:        rand.Reader,
        Signer:            caSigner,
        SignAlgorithm:     gost.AlgoR341012_256,
        ParentCertificate: ca.StdCertificate(),
    },
    ThisUpdate: time.Now(),
    NextUpdate: time.Now().Add(24 * time.Hour),
    Number:     big.NewInt(1),
    Revoked: []options.RevokedCertificate{
        {
            SerialNumber:   big.NewInt(42),
            RevocationDate: time.Now(),
            ReasonCode:     &reason,
        },
    },
})
if err != nil {
    log.Fatal(err)
}

if err := crl.Verify(ca); err != nil {
    log.Fatal(err)
}

if entry, revoked := crl.IsRevoked(big.NewInt(42)); revoked {
    fmt.Println("revoked at", entry.RevocationDate)
}
```

`crl.Raw` is the DER encoding. `CreateCRL` requires
`Issuer.ParentCertificate`; CRLs cannot be self-issued without a CA
certificate.

### Create and verify a PKCS#10 request

```go
csr, err := gostx509.CreateCertificateRequest(&options.CreateCertificateRequestOptions{
    Subject: options.SubjectOptions{
        Information: options.SubjetInformationOptions{
            CommonName:   "Example Leaf",
            Country:      []string{"RU"},
            Organization: []string{"Example"},
        },
        PublicKeyOptions: options.SubjectPublicKeyOptions{
            CurveOID:     x509gost.OIDParamTC26_256A,
            Algorithm:    gost.AlgoR341012_256,
            RawPublicKey: leafPub,
        },
    },
    Signer: options.SignerOptions{
        RandReader:    rand.Reader,
        Signer:        leafSigner,
        SignAlgorithm: gost.AlgoR341012_256,
    },
})
if err != nil {
    log.Fatal(err)
}

if err := csr.Verify(); err != nil {
    log.Fatal(err)
}

fmt.Println(csr.Subject.CommonName, csr.RawTBS != nil)
```

Requested extensions are encoded as a PKCS#9 `extensionRequest` attribute:

```go
csr, err := gostx509.CreateCertificateRequest(&options.CreateCertificateRequestOptions{
    Subject: leafSubject,
    Signer:  options.SignerOptions{RandReader: rand.Reader, Signer: leafSigner, SignAlgorithm: gost.AlgoR341012_256},
    RequestedExtensions: []pkix.Extension{
        {
            Id:    asn1.ObjectIdentifier{2, 5, 29, 19}, // basicConstraints
            Value: []byte{0x30, 0x00},
        },
    },
})
```

Parsed requests expose `Attributes`, `Extensions` (decoded
`extensionRequest`) and `PublicKey` (`Algorithm`, `CurveOID`,
`RawPublicKey`).

## Supported algorithms and curves

**Algorithms**

| `gost` constant | Meaning | Status |
|---|---|---|
| `AlgoR341012_256` | GOST R 34.10-2012, 256-bit key | supported |
| `AlgoR341012_512` | GOST R 34.10-2012, 512-bit key | supported |
| `AlgoR341001` | GOST R 34.10-2001 | rejected |

**Curves**

- TC26 256-bit: `OIDParamTC26_256A`, `256B`, `256C`, `256D`.
- TC26 512-bit: `OIDParamTC26_512A`, `512B`, `512C`.
- CryptoPro-A/B/C and the GOST R 34.10-2001 parameter sets are rejected.

Signature `AlgorithmIdentifier` values are encoded without the parameters
field, as required by RFC 9215.

## Project layout

```
gostx509/
  doc.go                  — package documentation
  gostcert.go             — Certificate wrapper and GOST field accessors
  create.go               — CreateCertificate
  parse.go                — wrapper over x509gost.ParseCertificate
  crl.go                  — CreateCRL, ParseCRL, CRL.Verify, CRL.IsRevoked
  csr.go                  — CreateCertificateRequest, ParseCertificateRequest, Verify
  gost/                   — public GOST algorithm enum and curve OIDs
  options/                — issuance options and validation
  internal/               — ASN.1 builders/parsers, models, software signer
  internal/asn1x/         — shared DER structures (certificate, CRL, PKCS#10)
  test/resources/rfc9215/ — reference vectors from RFC 9215 Appendix D
```

## Testing

```sh
go build ./...
go test ./...
go vet ./...
golangci-lint run ./...      # if installed
```

Integration tests that need an OpenSSL build with GOST support are guarded by
the `openssl` build tag and skip automatically when the local binary cannot
load the GOST engine:

```sh
go test -tags openssl ./test/...
```

## Normative references

- **R 1323565.1.023-2018** — primary source; it wins on any discrepancy.
- [RFC 9215](https://www.rfc-editor.org/rfc/rfc9215) — GOST R 34.10-2012 /
  R 34.11-2012 in X.509.
- [RFC 4491](https://www.rfc-editor.org/rfc/rfc4491) — GOST algorithms in
  X.509 (2001 profile).
- [RFC 7091](https://www.rfc-editor.org/rfc/rfc7091),
  [RFC 6986](https://www.rfc-editor.org/rfc/rfc6986) — 2012 signature and hash.
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) — X.509 and CRL profile.
- [RFC 2986](https://www.rfc-editor.org/rfc/rfc2986) — PKCS#10.

## License

BSD 2-Clause. See [LICENSE](LICENSE).
