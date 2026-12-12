package internal

import (
	"encoding/asn1"
	"fmt"

	"github.com/breadrock1/gostx509/internal/asn1x"
	"github.com/breadrock1/gostx509/internal/models"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// BuildSPKI builds a DER-encoded SubjectPublicKeyInfo for a GOST public key.
//
// publicKey must be the raw GOST public key in LE(X) || LE(Y) format.
// curveOID is the ASN.1 OID of the elliptic curve parameter set. algo is
// the GOSTAlgorithm identifying the key type (e.g. AlgoR341012_256).
func BuildSPKI(subjectPublicKey models.SubjectPublicKey) ([]byte, error) {
	alg, err := OIDPublicKeyByGostAlgorithm(subjectPublicKey.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("buildSPKI: get public key algorithm: %w", err)
	}

	digestOID, err := GostDigestFromCurveOID(subjectPublicKey.CurveOID, subjectPublicKey.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("buildSPKI: get digest algorithm: %w", err)
	}

	// GOST Parameters is a SEQUENCE { publicKeyParamSet, digestParamSet }
	// (RFC 9215, section 4.2).
	paramsDER, err := asn1.Marshal(asn1x.GostPublicKeyParameters{
		PublicKeyParamSet: subjectPublicKey.CurveOID,
		DigestParamSet:    digestOID,
	})
	if err != nil {
		return nil, fmt.Errorf("buildSPKI: marshal parameters: %w", err)
	}

	// The public key is wrapped in an OCTET STRING inside the BIT STRING,
	// per GOST SubjectPublicKeyInfo convention (see reference cert).
	rawPublicKey, err := asn1.Marshal(subjectPublicKey.RawPublicKey)
	if err != nil {
		return nil, fmt.Errorf("buildSPKI: marshal public key: %w", err)
	}

	spki, err := asn1.Marshal(asn1x.SubjectPublicKeyInfo{
		Algorithm: asn1x.AlgorithmIdentifier{
			Algorithm:  alg,
			Parameters: asn1.RawValue{FullBytes: paramsDER},
		},
		PublicKey: asn1.BitString{
			Bytes:     rawPublicKey,
			BitLength: len(rawPublicKey) * 8,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("buildSPKI: marshal SPKI: %w", err)
	}

	return spki, nil
}

// BuildSignatureAlgorithm builds a DER-encoded AlgorithmIdentifier for the
// GOST signature algorithm.
//
// Per RFC 9215 §2 the signature AlgorithmIdentifier MUST omit the parameters
// field (unlike the legacy OpenSSL GOST encoding, which emits a NULL
// Parameters element).
func BuildSignatureAlgorithm(sigAlgorithm x509gost.GOSTAlgorithm) ([]byte, error) {
	sigOID, err := OIDSignatureAlgorithmByGostAlgorithm(sigAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("buildSignatureAlgorithm: get signature algorithm: %w", err)
	}

	data, err := asn1.Marshal(asn1x.SignatureAlgorithmIdentifier{
		Algorithm: sigOID,
	})
	if err != nil {
		return nil, fmt.Errorf("buildSignatureAlgorithm: marshal identifier: %w", err)
	}

	return data, nil
}

// GostDigestFromCurveOID returns the digestParamSet OID to encode in the GOST
// SubjectPublicKeyInfo parameters for a given public key parameter set, per
// R 1323565.1.023-2018 §4.2 (RFC 9215 §4.2).
//
// It returns a nil ObjectIdentifier when the digestParamSet field is to be
// omitted from the parameters (the ASN.1 OPTIONAL field is then absent).
//
// For the GOST R 34.10-2001 public key parameter sets (id-GostR3410-2001
// Test / CryptoPro-A/B/C / XchA / XchB), §4.2 requires digestParamSet to be
// present and equal to id-tc26-digest-gost3411-12-256 (Streebog-256). For
// every other parameter set — the TC26 512-bit keys and 256-paramSetA/B/C/D —
// the field is omitted (SHOULD/MUST per §4.2), so nil is returned.
//
// algo is the GOST algorithm identifying the key/signature bit length and is
// retained for signature stability; it does not affect the result.
func GostDigestFromCurveOID(oid asn1.ObjectIdentifier, algo x509gost.GOSTAlgorithm) (asn1.ObjectIdentifier, error) {
	hashAlgo, err := GostDigestAlgorithmToOID(algo)
	if err != nil {
		return hashAlgo, fmt.Errorf("gostDigestFromCurveOID: %w", err)
	}

	switch {
	// MUST: digestParamSet present and equal to id-tc26-digest-gost3411-12-256
	// when publicKeyParamSet is a GOST R 34.10-2001 set (§4.2).
	case isCryptoPro2001(oid):
		return x509gost.OIDHashStreebog256, nil

	// SHOULD: digestParamSet omitted for a 512-bit GOST R 34.10-2012 key (§4.2).
	case algo == x509gost.AlgoR341012_512:
		return nil, nil

	// SHOULD: digestParamSet omitted for 256-paramSetA (§4.2).
	case oid.Equal(x509gost.OIDParamTC26_256A):
		return nil, nil

	// MUST: digestParamSet omitted for 256-paramSetB/C/D (§4.2).
	case isTC26256BCD(oid):
		return nil, nil

	// Default: any other TC26 parameter set (e.g. 512-bit sets) — omit (§4.2).
	default:
		return nil, nil
	}
}

// isCryptoPro2001 reports whether oid is one of the GOST R 34.10-2001 public
// key parameter sets listed in §4.2 as requiring a digestParamSet.
func isCryptoPro2001(oid asn1.ObjectIdentifier) bool {
	for _, c := range cryptoPro2001ParamSets {
		if oid.Equal(c) {
			return true
		}
	}
	return false
}

// isTC26256BCD reports whether oid is id-tc26-gost-3410-2012-256-paramSetB/C/D,
// for which §4.2 requires digestParamSet to be omitted.
func isTC26256BCD(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(x509gost.OIDParamTC26_256B) ||
		oid.Equal(x509gost.OIDParamTC26_256C) ||
		oid.Equal(x509gost.OIDParamTC26_256D)
}
