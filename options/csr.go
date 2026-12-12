package options

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"

	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal/models"
)

// SignerOptions describes the key used to sign a certificate request. Unlike
// IssuerOptions, no parent certificate is involved: a PKCS#10 request is
// self-signed.
type SignerOptions struct {
	// RandReader is the entropy source used during signing.
	RandReader io.Reader

	// Signer is the crypto.Signer that produces the GOST signature.
	Signer crypto.Signer

	// SignAlgorithm identifies the GOST signature algorithm.
	SignAlgorithm gost.GOSTAlgorithm
}

// BuildIssuer validates the signer options and wraps them in the internal
// issuer model (without a parent certificate).
func (s *SignerOptions) BuildIssuer() (*models.Issuer, error) {
	return models.CreateIssuer(s.RandReader, s.Signer, s.SignAlgorithm.ToX509(), nil)
}

// Attribute is one PKCS#10 Attribute: an OID and a SET OF DER values.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue
}

// CreateCertificateRequestOptions holds all parameters needed to create a
// PKCS#10 certificate request.
type CreateCertificateRequestOptions struct {
	// Subject describes the requested subject name and public key.
	Subject SubjectOptions

	// Signer describes the key that signs the request.
	Signer SignerOptions

	// Attributes are appended verbatim as PKCS#10 attributes.
	Attributes []Attribute

	// RequestedExtensions are encoded as an extensionRequest attribute
	// (1.2.840.113549.1.9.14). Attributes must not already contain that OID.
	RequestedExtensions []pkix.Extension
}
