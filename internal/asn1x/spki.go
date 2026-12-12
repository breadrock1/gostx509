package asn1x

import "encoding/asn1"

// SubjectPublicKeyInfo matches the X.509 SubjectPublicKeyInfo SEQUENCE
// (RFC 5280, section 4.1.2.7).
type SubjectPublicKeyInfo struct {
	Algorithm AlgorithmIdentifier
	PublicKey asn1.BitString
}

// GostPublicKeyParameters is the ASN.1 SEQUENCE carried in the
// AlgorithmIdentifier.Parameters of a GOST SubjectPublicKeyInfo
// (RFC 9215, section 4.2).
type GostPublicKeyParameters struct {
	PublicKeyParamSet asn1.ObjectIdentifier
	DigestParamSet    asn1.ObjectIdentifier `asn1:"optional"`
}
