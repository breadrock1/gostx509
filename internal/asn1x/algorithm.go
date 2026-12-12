package asn1x

import "encoding/asn1"

// AlgorithmIdentifier matches the X.509 AlgorithmIdentifier SEQUENCE
// (RFC 5280, section 4.1.1.2). The Parameters field is optional and carries
// GOST-specific parameter set OIDs for SubjectPublicKeyInfo.
type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// SignatureAlgorithmIdentifier is the signature AlgorithmIdentifier form used
// for GOST signatures, where the parameters field MUST be omitted
// (RFC 9215, section 2).
type SignatureAlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}
