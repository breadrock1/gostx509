package gostx509

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal"
	"github.com/breadrock1/gostx509/options"
)

var (
	oidCRLNumber              = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidReasonCode             = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidAuthorityKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// crlAuthorityKeyIdentifier is the AuthorityKeyIdentifier structure as carried
// in a CRL extension (RFC 5280, section 4.2.1.1).
type crlAuthorityKeyIdentifier struct {
	KeyID []byte `asn1:"tag:0,optional"`
}

// RevokedCertificate is one entry of a CRL revokedCertificates sequence.
type RevokedCertificate struct {
	SerialNumber   *big.Int
	RevocationDate time.Time
	ReasonCode     *int
	Extensions     []pkix.Extension
}

// CRL is a GOST-aware X.509 v2 certificate revocation list.
type CRL struct {
	// Raw is the original DER encoding of the CRL.
	Raw []byte

	// RawTBS is the DER encoding of tbsCertList, the signed part.
	RawTBS []byte

	// Issuer is the decoded CRL issuer name.
	Issuer pkix.Name

	// RawIssuer is the DER encoding of the issuer Name.
	RawIssuer []byte

	// ThisUpdate is the CRL issue time.
	ThisUpdate time.Time

	// NextUpdate is the time of the next CRL; zero when absent.
	NextUpdate time.Time

	// Number is the CRLNumber extension value; nil when absent.
	Number *big.Int

	// RevokedCertificates lists the CRL entries.
	RevokedCertificates []RevokedCertificate

	// Extensions are the CRL-level extensions.
	Extensions []pkix.Extension

	// SignatureAlgorithm identifies the GOST signature algorithm.
	SignatureAlgorithm gost.GOSTAlgorithm

	// signature is the raw signature over RawTBS.
	signature []byte
}

// CreateCRL creates and signs a DER-encoded GOST X.509 v2 CRL.
//
// The issuer name and AuthorityKeyIdentifier are taken from
// opts.Issuer.ParentCertificate, which is required.
func CreateCRL(opts *options.CreateCRLOptions) (*CRL, error) {
	if opts == nil {
		return nil, fmt.Errorf("CreateCRL: options are nil")
	}

	issuer, err := opts.BuildIssuer()
	if err != nil {
		return nil, fmt.Errorf("CreateCRL: %w", err)
	}

	info, err := opts.BuildCRLInformation()
	if err != nil {
		return nil, fmt.Errorf("CreateCRL: %w", err)
	}

	revoked, err := opts.BuildRevokedCertificates()
	if err != nil {
		return nil, fmt.Errorf("CreateCRL: %w", err)
	}

	der, err := internal.BuildCertificateList(issuer, info, revoked, opts.ExtraExtensions)
	if err != nil {
		return nil, fmt.Errorf("CreateCRL: %w", err)
	}

	crl, err := ParseCRL(der)
	if err != nil {
		return nil, fmt.Errorf("CreateCRL: parse result: %w", err)
	}

	return crl, nil
}

// ParseCRL parses a DER-encoded GOST X.509 v2 CRL.
func ParseCRL(der []byte) (*CRL, error) {
	parsed, err := internal.ParseCertificateList(der)
	if err != nil {
		return nil, fmt.Errorf("gostx509: parse CRL: %w", err)
	}

	number, err := parseCRLNumber(parsed.Extensions)
	if err != nil {
		return nil, fmt.Errorf("gostx509: parse CRL: %w", err)
	}

	revoked := make([]RevokedCertificate, 0, len(parsed.Revoked))
	for _, entry := range parsed.Revoked {
		reason, reasonErr := parseReasonCode(entry.Extensions)
		if reasonErr != nil {
			return nil, fmt.Errorf("gostx509: parse CRL: %w", reasonErr)
		}

		revoked = append(revoked, RevokedCertificate{
			SerialNumber:   entry.SerialNumber,
			RevocationDate: entry.RevocationDate,
			ReasonCode:     reason,
			Extensions:     entry.Extensions,
		})
	}

	return &CRL{
		Raw:                 der,
		RawTBS:              parsed.RawTBS,
		Issuer:              parsed.Issuer,
		RawIssuer:           parsed.RawIssuer,
		ThisUpdate:          parsed.ThisUpdate,
		NextUpdate:          parsed.NextUpdate,
		Number:              number,
		RevokedCertificates: revoked,
		Extensions:          parsed.Extensions,
		SignatureAlgorithm:  gost.FromX509(parsed.SignatureAlgorithm),
		signature:           parsed.Signature,
	}, nil
}

// Verify checks that the CRL was issued by issuer and that its signature is
// valid.
func (c *CRL) Verify(issuer *Certificate) error {
	if issuer == nil {
		return fmt.Errorf("verify CRL: issuer certificate is nil")
	}

	if !issuer.IsGOST() {
		return fmt.Errorf("verify CRL: issuer is not a GOST certificate")
	}

	if c.SignatureAlgorithm == gost.AlgoUnknown {
		return fmt.Errorf("verify CRL: unknown GOST signature algorithm")
	}

	std := issuer.StdCertificate()

	if !bytes.Equal(c.RawIssuer, std.RawSubject) {
		return fmt.Errorf("verify CRL: issuer name does not match the certificate")
	}

	if std.KeyUsage != 0 && std.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return fmt.Errorf("verify CRL: issuer certificate does not allow CRL signing")
	}

	if err := verifyCRLAuthorityKeyID(c.Extensions, std.SubjectKeyId); err != nil {
		return err
	}

	valid, err := internal.VerifyGOST(
		issuer.CurveOID(),
		issuer.PublicKeyRaw(),
		c.SignatureAlgorithm.ToX509(),
		c.RawTBS,
		c.signature,
	)
	if err != nil {
		return fmt.Errorf("verify CRL: %w", err)
	}
	if !valid {
		return fmt.Errorf("verify CRL: signature is invalid")
	}

	return nil
}

// IsRevoked reports whether serial appears in the CRL.
func (c *CRL) IsRevoked(serial *big.Int) (RevokedCertificate, bool) {
	if serial == nil {
		return RevokedCertificate{}, false
	}

	for _, entry := range c.RevokedCertificates {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(serial) == 0 {
			return entry, true
		}
	}

	return RevokedCertificate{}, false
}

func verifyCRLAuthorityKeyID(exts []pkix.Extension, subjectKeyID []byte) error {
	ext := findExtensionByOID(exts, oidAuthorityKeyIdentifier)
	if ext == nil {
		return nil
	}

	var aki crlAuthorityKeyIdentifier
	if _, err := asn1.Unmarshal(ext.Value, &aki); err != nil {
		return fmt.Errorf("verify CRL: parse AuthorityKeyIdentifier: %w", err)
	}

	if len(aki.KeyID) == 0 {
		return nil
	}

	if len(subjectKeyID) == 0 {
		return fmt.Errorf("verify CRL: issuer has no SubjectKeyId to match the AuthorityKeyIdentifier")
	}

	if !bytes.Equal(aki.KeyID, subjectKeyID) {
		return fmt.Errorf("verify CRL: AuthorityKeyIdentifier does not match the issuer")
	}

	return nil
}

func parseCRLNumber(exts []pkix.Extension) (*big.Int, error) {
	ext := findExtensionByOID(exts, oidCRLNumber)
	if ext == nil {
		//nolint:nilnil // an absent optional extension is not an error.
		return nil, nil
	}

	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(ext.Value, &raw); err != nil {
		return nil, fmt.Errorf("parse CRLNumber: %w", err)
	}
	if raw.Tag != asn1.TagInteger {
		return nil, fmt.Errorf("parse CRLNumber: expected INTEGER, got tag %d", raw.Tag)
	}

	return new(big.Int).SetBytes(raw.Bytes), nil
}

func parseReasonCode(exts []pkix.Extension) (*int, error) {
	ext := findExtensionByOID(exts, oidReasonCode)
	if ext == nil {
		//nolint:nilnil // an absent optional extension is not an error.
		return nil, nil
	}

	var code asn1.Enumerated
	if _, err := asn1.Unmarshal(ext.Value, &code); err != nil {
		return nil, fmt.Errorf("parse reasonCode: %w", err)
	}

	reason := int(code)

	return &reason, nil
}

func findExtensionByOID(exts []pkix.Extension, oid asn1.ObjectIdentifier) *pkix.Extension {
	for i := range exts {
		if exts[i].Id.Equal(oid) {
			return &exts[i]
		}
	}

	return nil
}
