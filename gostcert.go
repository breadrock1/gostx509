package gostcert

import (
	"crypto/x509"
	"encoding/asn1"

	"github.com/breadrock1/gostx509/gost"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// Certificate is a GOST-aware X.509 certificate.
//
// It mirrors every field from x509gost.Certificate, keeping the underlying
// implementation (currently tarantool/go-gostcrypto) as an internal detail.
//
// Note: For GOST-signed certificates SignatureAlgorithm in the underlying
// *x509.Certificate (returned by StdCertificate) will be
// UnknownSignatureAlgorithm because the standard library cannot verify
// GOST signatures.
type Certificate struct {
	cert *x509gost.Certificate
}

// StdCertificate returns the underlying standard-library *x509.Certificate.
//
// The returned value contains all standard X.509 fields (Subject, Issuer,
// NotBefore, NotAfter, SerialNumber, etc.) parsed from the DER blob.
// GOST-specific fields (IsGOST, GOSTAlgo, SigGOSTAlgo, PubKeyRaw) are
// accessible only through the gostcert.Certificate wrapper.
func (c *Certificate) StdCertificate() *x509.Certificate {
	return c.cert.Stdlib
}

// GetRawCertificate returns raw bytes slice of parsed GOST certificate.
func (c *Certificate) GetRawCertificate() []byte {
	return c.cert.Raw
}

// IsGOST reports whether the certificate is signed with a GOST algorithm.
func (c *Certificate) IsGOST() bool {
	return c.cert.IsGOST
}

// GOSTAlgorithm returns the GOST algorithm of the certificate's subject key.
// It returns gost.AlgoUnknown for a non-GOST certificate.
func (c *Certificate) GOSTAlgorithm() gost.GOSTAlgorithm {
	return gost.FromX509(c.cert.GOSTAlgo)
}

// SignatureAlgorithm returns the GOST algorithm used to sign the certificate.
// It returns gost.AlgoUnknown for a non-GOST certificate.
func (c *Certificate) SignatureAlgorithm() gost.GOSTAlgorithm {
	return gost.FromX509(c.cert.SigGOSTAlgo)
}

// CurveOID returns the elliptic curve parameter-set OID of the subject key.
// It returns nil for a non-GOST certificate.
func (c *Certificate) CurveOID() asn1.ObjectIdentifier {
	return c.cert.CurveOID
}

// PublicKeyRaw returns the raw GOST public key in LE(X) || LE(Y) format.
// It returns nil for a non-GOST certificate.
func (c *Certificate) PublicKeyRaw() []byte {
	return c.cert.PubKeyRaw
}
