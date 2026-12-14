package gostx509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal"
	"github.com/breadrock1/gostx509/internal/asn1x"
	"github.com/breadrock1/gostx509/options"
)

// PublicKeyInfo describes the public key carried by a certificate request.
type PublicKeyInfo struct {
	// Algorithm identifies the GOST public key algorithm.
	Algorithm gost.GOSTAlgorithm

	// CurveOID is the elliptic curve parameter-set OID.
	CurveOID asn1.ObjectIdentifier

	// RawPublicKey is the raw GOST public key in LE(X) || LE(Y) format.
	RawPublicKey []byte
}

// Attribute is one PKCS#10 attribute: an OID and its DER-encoded values.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue
}

// CertificateRequest is a parsed GOST PKCS#10 certificate request.
type CertificateRequest struct {
	// Raw is the original DER encoding of the request.
	Raw []byte

	// RawTBS is the DER encoding of CertificationRequestInfo, the signed part.
	RawTBS []byte

	// RawSubject is the DER encoding of the subject Name.
	RawSubject []byte

	// Subject is the decoded subject name.
	Subject pkix.Name

	// PublicKey is the requested public key.
	PublicKey PublicKeyInfo

	// Attributes are the PKCS#10 attributes.
	Attributes []Attribute

	// Extensions are the requested X.509 extensions decoded from the
	// extensionRequest attribute; nil when absent.
	Extensions []pkix.Extension

	// SignatureAlgorithm identifies the GOST signature algorithm.
	SignatureAlgorithm gost.GOSTAlgorithm

	// signature is the raw signature over RawTBS.
	signature []byte
}

// CreateCertificateRequest creates a DER-encoded, self-signed GOST PKCS#10
// certificate request.
func CreateCertificateRequest(opts *options.CreateCertificateRequestOptions) (*CertificateRequest, error) {
	if opts == nil {
		return nil, fmt.Errorf("CreateCertificateRequest: options are nil")
	}

	subject, err := opts.Subject.BuildSubject()
	if err != nil {
		return nil, fmt.Errorf("CreateCertificateRequest: %w", err)
	}

	issuer, err := opts.Signer.BuildIssuer()
	if err != nil {
		return nil, fmt.Errorf("CreateCertificateRequest: %w", err)
	}

	attributes := make([]asn1x.Attribute, 0, len(opts.Attributes))
	for _, attr := range opts.Attributes {
		attributes = append(attributes, asn1x.Attribute{
			Type:   attr.Type,
			Values: attr.Values,
		})
	}

	attributesContent, err := internal.BuildAttributes(attributes, opts.RequestedExtensions)
	if err != nil {
		return nil, fmt.Errorf("CreateCertificateRequest: %w", err)
	}

	der, err := internal.BuildCertificateRequest(issuer, subject, attributesContent)
	if err != nil {
		return nil, fmt.Errorf("CreateCertificateRequest: %w", err)
	}

	request, err := ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("CreateCertificateRequest: parse result: %w", err)
	}

	return request, nil
}

// ParseCertificateRequest parses a DER-encoded GOST PKCS#10 certificate
// request.
func ParseCertificateRequest(der []byte) (*CertificateRequest, error) {
	parsed, err := internal.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("gostx509: parse certificate request: %w", err)
	}

	attributes := make([]Attribute, 0, len(parsed.Attributes))
	for _, attr := range parsed.Attributes {
		attributes = append(attributes, Attribute{
			Type:   attr.Type,
			Values: attr.Values,
		})
	}

	return &CertificateRequest{
		Raw:        der,
		RawTBS:     parsed.RawInfo,
		RawSubject: parsed.RawSubject,
		Subject:    parsed.Subject,
		PublicKey: PublicKeyInfo{
			Algorithm:    gost.FromX509(parsed.PublicKey.Algorithm),
			CurveOID:     parsed.PublicKey.CurveOID,
			RawPublicKey: parsed.PublicKey.RawPublicKey,
		},
		Attributes:         attributes,
		Extensions:         parsed.Extensions,
		SignatureAlgorithm: gost.FromX509(parsed.SignatureAlgorithm),
		signature:          parsed.Signature,
	}, nil
}

// Verify checks the request's self-signature with the public key it carries.
func (r *CertificateRequest) Verify() error {
	if r == nil {
		return fmt.Errorf("verify certificate request: request is nil")
	}

	if r.SignatureAlgorithm == gost.AlgoUnknown {
		return fmt.Errorf("verify certificate request: unknown GOST signature algorithm")
	}

	valid, err := internal.VerifyGOST(
		r.PublicKey.CurveOID,
		r.PublicKey.RawPublicKey,
		r.SignatureAlgorithm.ToX509(),
		r.RawTBS,
		r.signature,
	)
	if err != nil {
		return fmt.Errorf("verify certificate request: %w", err)
	}
	if !valid {
		return fmt.Errorf("verify certificate request: signature is invalid")
	}

	return nil
}
