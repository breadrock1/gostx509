package internal

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"sort"

	"github.com/breadrock1/gostx509/internal/asn1x"
	"github.com/breadrock1/gostx509/internal/models"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// oidExtensionRequest is the PKCS#9 extensionRequest attribute
// (1.2.840.113549.1.9.14).
var oidExtensionRequest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}

// ParsedCertificateRequest is the internal representation of a parsed PKCS#10
// request.
type ParsedCertificateRequest struct {
	Raw                   []byte
	RawInfo               []byte
	RawSubject            []byte
	Version               int
	Subject               pkix.Name
	PublicKey             models.SubjectPublicKey
	Attributes            []asn1x.Attribute
	Extensions            []pkix.Extension
	SignatureAlgorithmOID asn1.ObjectIdentifier
	SignatureAlgorithm    x509gost.GOSTAlgorithm
	Signature             []byte
}

// BuildAttributes encodes PKCS#10 attributes as the content of the
// [0] IMPLICIT SET OF Attribute field (without the context tag itself).
//
// Requested extensions are wrapped into an extensionRequest attribute. The
// encoded attributes are sorted by their DER encoding, as SET OF requires.
func BuildAttributes(attrs []asn1x.Attribute, requested []pkix.Extension) ([]byte, error) {
	if len(requested) > 0 {
		for _, attr := range attrs {
			if attr.Type.Equal(oidExtensionRequest) {
				return nil, fmt.Errorf("extensionRequest attribute and RequestedExtensions are both set")
			}
		}

		extensionsDER, err := MarshalExtensionsSequence(requested)
		if err != nil {
			return nil, fmt.Errorf("build attributes: %w", err)
		}

		attrs = append(attrs, asn1x.Attribute{
			Type:   oidExtensionRequest,
			Values: []asn1.RawValue{{FullBytes: extensionsDER}},
		})
	}

	if len(attrs) == 0 {
		return nil, nil
	}

	encoded := make([][]byte, 0, len(attrs))
	for _, attr := range attrs {
		der, err := asn1.Marshal(attr)
		if err != nil {
			return nil, fmt.Errorf("build attributes: marshal attribute %s: %w", attr.Type, err)
		}

		encoded = append(encoded, der)
	}

	sort.Slice(encoded, func(i, j int) bool {
		return bytes.Compare(encoded[i], encoded[j]) < 0
	})

	return ConcatBytes(encoded...), nil
}

// BuildCertificateRequest assembles and signs a DER-encoded PKCS#10 request.
//
// attributesContent is the already-encoded content of the [0] IMPLICIT
// SET OF Attribute field; nil encodes an empty set as A0 00.
func BuildCertificateRequest(
	issuer *models.Issuer,
	subject *models.Subject,
	attributesContent []byte,
) ([]byte, error) {
	if issuer == nil || subject == nil {
		return nil, fmt.Errorf("build certificate request: issuer and subject are required")
	}

	versionDER, err := asn1.Marshal(0)
	if err != nil {
		return nil, fmt.Errorf("build certificate request: marshal version: %w", err)
	}

	subjectDER, err := BuildSubjectDER(subject)
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	spki, err := BuildSPKI(subject.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	attributesDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      attributesContent,
	})
	if err != nil {
		return nil, fmt.Errorf("build certificate request: marshal attributes: %w", err)
	}

	infoDER, err := MarshalSequence(ConcatBytes(versionDER, subjectDER, spki, attributesDER))
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	sigAlgoDER, err := BuildSignatureAlgorithm(issuer.SignAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	sig, err := SignGOST(issuer.RandReader, issuer.Signer, issuer.SignAlgorithm, infoDER)
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	sigBitDER, err := BuildSigBitString(sig)
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	requestDER, err := MarshalSequence(ConcatBytes(infoDER, sigAlgoDER, sigBitDER))
	if err != nil {
		return nil, fmt.Errorf("build certificate request: %w", err)
	}

	return requestDER, nil
}

// ParseCertificateRequest parses a DER-encoded PKCS#10 certificate request.
func ParseCertificateRequest(der []byte) (*ParsedCertificateRequest, error) {
	var request asn1x.CertificationRequest

	rest, err := asn1.Unmarshal(der, &request)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("parse certificate request: trailing data after CertificationRequest")
	}

	var info asn1x.CertificationRequestInfo

	rest, err = asn1.Unmarshal(request.Info.FullBytes, &info)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: CertificationRequestInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("parse certificate request: trailing data after CertificationRequestInfo")
	}

	if info.Version != 0 {
		return nil, fmt.Errorf("parse certificate request: unsupported version %d", info.Version)
	}

	if len(info.Attributes.FullBytes) == 0 {
		return nil, fmt.Errorf("parse certificate request: attributes field is missing")
	}

	subject, err := parseName(info.Subject)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: subject: %w", err)
	}

	publicKey, err := parseSubjectPublicKey(info.SubjectPublicKeyInfo)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: %w", err)
	}

	sigAlgo, err := SignatureAlgorithmByOID(request.SignatureAlgorithm.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: %w", err)
	}

	attributes, err := parseAttributes(info.Attributes.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: %w", err)
	}

	extensions, err := extensionsFromAttributes(attributes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: %w", err)
	}

	return &ParsedCertificateRequest{
		Raw:                   der,
		RawInfo:               request.Info.FullBytes,
		RawSubject:            info.Subject.FullBytes,
		Version:               info.Version,
		Subject:               subject,
		PublicKey:             publicKey,
		Attributes:            attributes,
		Extensions:            extensions,
		SignatureAlgorithmOID: request.SignatureAlgorithm.Algorithm,
		SignatureAlgorithm:    sigAlgo,
		Signature:             request.Signature.Bytes,
	}, nil
}

func parseName(raw asn1.RawValue) (pkix.Name, error) {
	var rdns pkix.RDNSequence

	if _, err := asn1.Unmarshal(raw.FullBytes, &rdns); err != nil {
		return pkix.Name{}, err
	}

	var name pkix.Name
	name.FillFromRDNSequence(&rdns)

	return name, nil
}

func parseSubjectPublicKey(raw asn1.RawValue) (models.SubjectPublicKey, error) {
	var spki asn1x.SubjectPublicKeyInfo

	if _, err := asn1.Unmarshal(raw.FullBytes, &spki); err != nil {
		return models.SubjectPublicKey{}, fmt.Errorf("SubjectPublicKeyInfo: %w", err)
	}

	algorithm, err := PublicKeyAlgorithmByOID(spki.Algorithm.Algorithm)
	if err != nil {
		return models.SubjectPublicKey{}, err
	}

	var params asn1x.GostPublicKeyParameters

	if _, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &params); err != nil {
		return models.SubjectPublicKey{}, fmt.Errorf("SPKI parameters: %w", err)
	}

	var rawKey []byte

	if _, err := asn1.Unmarshal(spki.PublicKey.Bytes, &rawKey); err != nil {
		return models.SubjectPublicKey{}, fmt.Errorf("public key BIT STRING: %w", err)
	}

	publicKey, err := models.CreateSubjectPublicKey(params.PublicKeyParamSet, algorithm, rawKey)
	if err != nil {
		return models.SubjectPublicKey{}, err
	}

	return publicKey, nil
}

func parseAttributes(content []byte) ([]asn1x.Attribute, error) {
	var attributes []asn1x.Attribute

	for len(content) > 0 {
		var attribute asn1x.Attribute

		rest, err := asn1.Unmarshal(content, &attribute)
		if err != nil {
			return nil, fmt.Errorf("attribute: %w", err)
		}

		attributes = append(attributes, attribute)
		content = rest
	}

	return attributes, nil
}

func extensionsFromAttributes(attributes []asn1x.Attribute) ([]pkix.Extension, error) {
	var extensions []pkix.Extension

	found := false

	for _, attribute := range attributes {
		if !attribute.Type.Equal(oidExtensionRequest) {
			continue
		}

		if found {
			return nil, fmt.Errorf("multiple extensionRequest attributes")
		}
		found = true

		if len(attribute.Values) != 1 {
			return nil, fmt.Errorf("extensionRequest must carry exactly one value")
		}

		if _, err := asn1.Unmarshal(attribute.Values[0].FullBytes, &extensions); err != nil {
			return nil, fmt.Errorf("extensionRequest: %w", err)
		}
	}

	return extensions, nil
}
