package internal

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/breadrock1/gostx509/internal/models"
)

// ExtensionsOptions carries the caller-controlled extension inputs. It keeps
// the internal layer independent of the public options package.
type ExtensionsOptions struct {
	IsCA              bool
	PathLenConstraint *int
	KeyUsage          x509.KeyUsage
	ExtraExtensions   []pkix.Extension
}

// ASN.1 structures for extension content encoding.

// basicConstraints matches RFC 5280 §4.2.1.9.
// The default:-1 sentinel distinguishes "not set" from pathLenConstraint=0.
type basicConstraints struct {
	IsCA    bool `asn1:"optional"`
	PathLen int  `asn1:"optional,default:-1"`
}

// authKeyID matches the ASN.1 AuthorityKeyIdentifier extension
// (RFC 5280, section 4.2.1.1). Only keyIdentifier is populated
// for self-issued certificates.
type authKeyID struct {
	KeyID []byte `asn1:"tag:0,optional"`
}

// BuildExtensions assembles the X.509v3 extensions for a GOST
// certificate:
//
//   - BasicConstraints — CA flag and optional pathLenConstraint
//   - SubjectKeyIdentifier — Streebog-256 digest of the raw subject public key
//   - AuthorityKeyIdentifier — the parent's SubjectKeyIdentifier, or the
//     subject's own SKI for self-issued certificates
//   - KeyUsage — emitted only when opts.KeyUsage is non-zero
//   - ExtraExtensions — appended verbatim
func BuildExtensions(
	subject *models.Subject,
	issuer *models.Issuer,
	opts ExtensionsOptions,
) ([]pkix.Extension, error) {
	var exts []pkix.Extension

	// 1. BasicConstraints.
	basicConstraintExt, err := buildBasicConstraintsExtension(opts.IsCA, opts.PathLenConstraint)
	if err != nil {
		return nil, fmt.Errorf("buildBasicConstraintsExtension: %w", err)
	}
	exts = append(exts, basicConstraintExt)

	// 2. SubjectKeyIdentifier = Streebog-256 of the raw subject public key.
	skiDigest, err := HashForGOST(issuer.SignAlgorithm, subject.PublicKey.RawPublicKey)
	if err != nil {
		return nil, fmt.Errorf("buildStandardExtensions: %w", err)
	}

	subjectKeyExt, err := buildSubjectKeyIdentifierExtension(skiDigest)
	if err != nil {
		return nil, fmt.Errorf("buildStandardExtensions: %w", err)
	}
	exts = append(exts, subjectKeyExt)

	// 3. AuthorityKeyIdentifier: the parent's SKI when a parent is present,
	// otherwise the subject's own SKI (self-issued certificate).
	akiKeyID := skiDigest
	if parent := issuer.GetParentCertificate(); parent != nil && len(parent.SubjectKeyId) > 0 {
		akiKeyID = parent.SubjectKeyId
	}

	authKeyExt, err := buildAuthorityKeyIdentifierExtension(akiKeyID)
	if err != nil {
		return nil, fmt.Errorf("buildStandardExtensions: %w", err)
	}
	exts = append(exts, authKeyExt)

	// 4. KeyUsage (critical), only when explicitly requested.
	kuExt, err := buildKeyUsageExtension(opts.KeyUsage)
	if err != nil {
		return nil, fmt.Errorf("buildStandardExtensions: %w", err)
	}
	if opts.KeyUsage != 0 {
		exts = append(exts, kuExt)
	}

	// 5. Extra extensions appended verbatim.
	exts = append(exts, opts.ExtraExtensions...)

	return exts, nil
}

// ConvertExtensionsToRawBytes serializes a slice of pkix.Extension into the DER-encoded
// [3] EXPLICIT Extensions field of TBSCertificate (RFC 5280, section 4.1.2.9).
//
// Returns nil, nil if extensions is empty (no extensions tag is written).
func ConvertExtensionsToRawBytes(extensions []pkix.Extension) ([]byte, error) {
	seq, err := MarshalExtensionsSequence(extensions)
	if err != nil {
		return nil, err
	}
	if seq == nil {
		return nil, nil
	}

	// [3] EXPLICIT Extensions (RFC 5280, section 4.1.2.9).
	expl, err := MarshalExplicit(seq, 3)
	if err != nil {
		return nil, fmt.Errorf("buildExtension: marshal explicit: %w", err)
	}

	return expl, nil
}

// MarshalExtensionsSequence serializes extensions as a DER
// Extensions ::= SEQUENCE OF Extension value.
//
// It returns nil, nil when extensions is empty, so callers can omit the
// optional field entirely instead of writing an empty SEQUENCE.
func MarshalExtensionsSequence(extensions []pkix.Extension) ([]byte, error) {
	if len(extensions) == 0 {
		return nil, nil
	}

	var derExtension [][]byte
	for _, pkixExt := range extensions {
		extData, err := asn1.Marshal(pkix.Extension{
			Id:       pkixExt.Id,
			Critical: pkixExt.Critical,
			Value:    pkixExt.Value,
		})
		if err != nil {
			return nil, fmt.Errorf("buildExtension: marshal extension %v: %w", pkixExt.Id, err)
		}

		derExtension = append(derExtension, extData)
	}

	seq, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      ConcatBytes(derExtension...),
	})
	if err != nil {
		return nil, fmt.Errorf("buildExtension: marshal sequence: %w", err)
	}

	return seq, nil
}

// MarshalExplicit wraps already DER-encoded content in a context-specific
// [tag] EXPLICIT element.
func MarshalExplicit(content []byte, tag int) ([]byte, error) {
	der, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      content,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal explicit tag %d: %w", tag, err)
	}

	return der, nil
}

// buildSubjectKeyIdentifierExtension builds a SubjectKeyIdentifier extension
// with the given key identifier bytes.
//
// keyID should be the 160-bit (20-byte) SHA-1 hash of the public key.
// Per RFC 5280, section 4.2.1.2, SubjectKeyIdentifier ::= KeyIdentifier
// which is an OCTET STRING wrapped in an outer OCTET STRING (the extnValue).
func buildSubjectKeyIdentifierExtension(keyID []byte) (pkix.Extension, error) {
	var pkixExtension pkix.Extension

	// SubjectKeyIdentifier ::= KeyIdentifier (OCTET STRING).
	// The Value carried in pkix.Extension is this single DER element; the
	// surrounding extnValue OCTET STRING is added when the Extension is encoded.
	content, err := asn1.Marshal(keyID)
	if err != nil {
		return pkixExtension, fmt.Errorf("BuildSubjectKeyIdentifierExtension: %w", err)
	}

	pkixExtension = pkix.Extension{
		Id:    oidSubjectKeyIdentifier,
		Value: content,
	}

	return pkixExtension, nil
}

// buildAuthorityKeyIdentifierExtension builds an AuthorityKeyIdentifier
// extension with the given key identifier (typically the same as the
// SubjectKeyIdentifier for self-issued certificates).
//
// Per RFC 5280, section 4.2.1.1, the keyIdentifier is an OCTET STRING
// carried in an implicit [0] tag inside a SEQUENCE, then wrapped in
// an OCTET STRING (the extnValue).
func buildAuthorityKeyIdentifierExtension(keyID []byte) (pkix.Extension, error) {
	var pkixExtension pkix.Extension

	// AuthorityKeyIdentifier ::= KeyIdentifier (OCTET STRING).
	// The Value carried in pkix.Extension is this single DER element; the
	// surrounding extnValue OCTET STRING is added when the Extension is encoded.
	content, err := asn1.Marshal(authKeyID{KeyID: keyID})
	if err != nil {
		return pkixExtension, fmt.Errorf("BuildAuthorityKeyIdentifierExtension: %w", err)
	}

	pkixExtension = pkix.Extension{
		Id:    oidAuthorityKeyIdentifier,
		Value: content,
	}

	return pkixExtension, nil
}

// buildBasicConstraintsExtension builds a BasicConstraints extension.
// When pathLen is nil, pathLenConstraint is omitted from the ASN.1.
// When pathLen is 0, pathLenConstraint=0 is encoded (leaf-only).
func buildBasicConstraintsExtension(isCA bool, pathLen *int) (pkix.Extension, error) {
	var pkixExtension pkix.Extension

	bc := basicConstraints{IsCA: isCA, PathLen: -1}
	if pathLen != nil {
		bc.PathLen = *pathLen
	}

	content, err := asn1.Marshal(bc)
	if err != nil {
		return pkixExtension, fmt.Errorf("BuildBasicConstraintsExtension: %w", err)
	}

	pkixExtension = pkix.Extension{
		Id:       oidBasicConstraints,
		Critical: true,
		Value:    content,
	}

	return pkixExtension, nil
}

// buildKeyUsageExtension builds a KeyUsage extension from a x509.KeyUsage bitmask.
// OID 2.5.29.15, marked critical per RFC 5280.
func buildKeyUsageExtension(keyUsage x509.KeyUsage) (pkix.Extension, error) {
	var pkixExtension pkix.Extension

	kuBytes := make([]byte, 2)
	kuBitLen := 0

	for _, usage := range keyUsageBits {
		if keyUsage&usage.usage == 0 {
			continue
		}

		kuBytes[usage.bit/8] |= 0x80 >> (usage.bit % 8)
		if usage.bit+1 > kuBitLen {
			kuBitLen = usage.bit + 1
		}
	}

	// Trim the DER BIT STRING to the bytes that actually carry bits, otherwise
	// encoding/asn1 emits a trailing zero byte and the wrong BitLength.
	bitString := asn1.BitString{
		Bytes:     kuBytes[:(kuBitLen+7)/8],
		BitLength: kuBitLen,
	}
	content, err := asn1.Marshal(bitString)
	if err != nil {
		return pkixExtension, fmt.Errorf("BuildKeyUsageExtension: %w", err)
	}

	pkixExtension = pkix.Extension{
		Id:       oidKeyUsage,
		Critical: true,
		Value:    content,
	}

	return pkixExtension, nil
}
