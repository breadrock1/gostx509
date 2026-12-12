package asn1x

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"
)

// CertificateList matches the X.509 CertificateList SEQUENCE
// (RFC 5280, section 5.1).
type CertificateList struct {
	TBS                asn1.RawValue
	SignatureAlgorithm AlgorithmIdentifier
	Signature          asn1.BitString
}

// TBSCertList matches the TBSCertList SEQUENCE (RFC 5280, section 5.1).
// It is used for parsing only; the issuer is encoded by hand when building a
// CRL because encoding/asn1 cannot omit an optional time.Time field.
type TBSCertList struct {
	Version             int                       `asn1:"optional"`
	Signature           AlgorithmIdentifier       `asn1:"optional"`
	Issuer              asn1.RawValue             `asn1:"optional"`
	ThisUpdate          time.Time                 `asn1:"optional"`
	NextUpdate          time.Time                 `asn1:"optional"`
	RevokedCertificates []RevokedCertificateEntry `asn1:"optional"`
	CRLExtensions       asn1.RawValue             `asn1:"optional,tag:0"`
}

// RevokedCertificateEntry matches one element of revokedCertificates
// (RFC 5280, section 5.1).
type RevokedCertificateEntry struct {
	SerialNumber   *big.Int
	RevocationDate time.Time
	Extensions     []pkix.Extension `asn1:"optional"`
}
