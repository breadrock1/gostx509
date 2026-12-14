// Package gostx509 issues, parses, revokes and validates GOST X.509 certificates in pure Go.
//
// It covers certificate issuance, CRLs and PKCS#10 requests per
// R 1323565.1.023-2018, building on github.com/tarantool/go-gostcrypto for
// the GOST primitives and certificate parsing.
//
// Status: certificate issuance, CRLs and PKCS#10 requests are implemented;
// revocation checking during chain validation is planned.
package gostx509
