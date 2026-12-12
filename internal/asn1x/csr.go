package asn1x

import "encoding/asn1"

// CertificationRequest matches the PKCS#10 CertificationRequest SEQUENCE
// (RFC 2986, section 4.1).
type CertificationRequest struct {
	Info               asn1.RawValue
	SignatureAlgorithm AlgorithmIdentifier
	Signature          asn1.BitString
}

// CertificationRequestInfo holds the parsed CertificationRequestInfo SEQUENCE
// (RFC 2986, section 4.1). Attributes is the context-specific [0] IMPLICIT
// SET OF Attribute field; its Bytes are the concatenated Attribute elements.
type CertificationRequestInfo struct {
	Version              int
	Subject              asn1.RawValue
	SubjectPublicKeyInfo asn1.RawValue
	Attributes           asn1.RawValue `asn1:"optional,tag:0"`
}

// Attribute matches one PKCS#10 Attribute SEQUENCE
// (RFC 2986, section 4.1): type OID and SET OF values.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}
