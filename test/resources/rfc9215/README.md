# RFC 9215 reference vectors

DER files decoded from the examples in RFC 9215, Appendix D.2
(GOST R 34.10-2012, TC26-256-A parameters):

| File                   | RFC section | Content                                                                       |
|------------------------|-------------|-------------------------------------------------------------------------------|
| `csr_tc26_256a.der`    | D.2.1       | PKCS#10 certificate request                                                   |
| `cert_tc26_256a.der`   | D.2.2       | Self-signed certificate for the same key                                      |
| `crl_tc26_256a.der`    | D.2.3       | X.509 v2 CRL for the same issuer                                              |
| `csr_tc26_512test.der` | D.3.1       | CSR on the 512-bit test parameter set (must be rejected)                      |
| `csr_cryptopro_a.der`  | D.1.1       | CSR on the forbidden CryptoPro-A (GOST R 34.10-2001) curve (must be rejected) |

Source: `github.com/tarantool/go-gostcrypto@v0.1.0/x509gost/rfc/rfc9215.txt`.
