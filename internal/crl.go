package internal

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/breadrock1/gostx509/internal/asn1x"
	"github.com/breadrock1/gostx509/internal/models"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// ParsedCRL is the internal representation of a parsed CRL. It deliberately
// carries only raw/typed fields; the public gostx509.CRL layers on accessors
// and higher-level helpers.
type ParsedCRL struct {
	Raw                   []byte
	RawTBS                []byte
	RawIssuer             []byte
	Issuer                pkix.Name
	ThisUpdate            time.Time
	NextUpdate            time.Time
	Revoked               []ParsedRevokedCertificate
	Extensions            []pkix.Extension
	SignatureAlgorithmOID asn1.ObjectIdentifier
	SignatureAlgorithm    x509gost.GOSTAlgorithm
	Signature             []byte
}

// ParsedRevokedCertificate is one parsed revokedCertificates entry.
type ParsedRevokedCertificate struct {
	SerialNumber   *big.Int
	RevocationDate time.Time
	Extensions     []pkix.Extension
}

// BuildCertificateList assembles and signs a DER-encoded X.509 v2 CRL.
//
// The issuer name is taken from issuer.ParentCertificate.RawSubject (falling
// back to marshalling its Subject), and its SubjectKeyId is emitted as the
// AuthorityKeyIdentifier when present.
func BuildCertificateList(
	issuer *models.Issuer,
	info *models.CRLInformation,
	revoked []models.RevokedCertificate,
	extraExts []pkix.Extension,
) ([]byte, error) {
	if issuer == nil || info == nil {
		return nil, fmt.Errorf("build CRL: issuer and information are required")
	}

	parent := issuer.GetParentCertificate()
	if parent == nil {
		return nil, fmt.Errorf("build CRL: parent certificate is required")
	}

	sigAlgoDER, err := BuildSignatureAlgorithm(issuer.SignAlgorithm)
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	issuerDER, err := issuerNameDER(parent)
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	versionDER, err := asn1.Marshal(1) // v2
	if err != nil {
		return nil, fmt.Errorf("build CRL: marshal version: %w", err)
	}

	thisUpdateDER, err := asn1.Marshal(info.ThisUpdate.UTC())
	if err != nil {
		return nil, fmt.Errorf("build CRL: marshal thisUpdate: %w", err)
	}

	tbsParts := [][]byte{versionDER, sigAlgoDER, issuerDER, thisUpdateDER}

	if !info.NextUpdate.IsZero() {
		nextUpdateDER, marshalErr := asn1.Marshal(info.NextUpdate.UTC())
		if marshalErr != nil {
			return nil, fmt.Errorf("build CRL: marshal nextUpdate: %w", marshalErr)
		}
		tbsParts = append(tbsParts, nextUpdateDER)
	}

	if len(revoked) > 0 {
		revokedDER, buildErr := buildRevokedCertificatesDER(revoked)
		if buildErr != nil {
			return nil, fmt.Errorf("build CRL: %w", buildErr)
		}
		tbsParts = append(tbsParts, revokedDER)
	}

	crlExts, err := buildCRLExtensions(parent, info.Number, extraExts)
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	extsSequence, err := MarshalExtensionsSequence(crlExts)
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}
	if extsSequence != nil {
		extsDER, explicitErr := MarshalExplicit(extsSequence, 0)
		if explicitErr != nil {
			return nil, fmt.Errorf("build CRL: %w", explicitErr)
		}
		tbsParts = append(tbsParts, extsDER)
	}

	tbsDER, err := MarshalSequence(ConcatBytes(tbsParts...))
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	sig, err := SignGOST(issuer.RandReader, issuer.Signer, issuer.SignAlgorithm, tbsDER)
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	sigBitDER, err := BuildSigBitString(sig)
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	crlDER, err := MarshalSequence(ConcatBytes(tbsDER, sigAlgoDER, sigBitDER))
	if err != nil {
		return nil, fmt.Errorf("build CRL: %w", err)
	}

	return crlDER, nil
}

// issuerNameDER returns the DER-encoded issuer Name, reusing the parent
// certificate's RawSubject when available.
func issuerNameDER(parent *x509.Certificate) ([]byte, error) {
	if len(parent.RawSubject) > 0 {
		return parent.RawSubject, nil
	}

	der, err := asn1.Marshal(parent.Subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("marshal issuer: %w", err)
	}

	return der, nil
}

// buildRevokedCertificatesDER encodes revokedCertificates ::= SEQUENCE OF
// SEQUENCE { userCertificate, revocationDate, crlEntryExtensions OPTIONAL }.
func buildRevokedCertificatesDER(revoked []models.RevokedCertificate) ([]byte, error) {
	entries := make([][]byte, 0, len(revoked))

	for _, entry := range revoked {
		serialDER, err := asn1.Marshal(entry.SerialNumber)
		if err != nil {
			return nil, fmt.Errorf("marshal revoked serial: %w", err)
		}

		dateDER, err := asn1.Marshal(entry.RevocationDate.UTC())
		if err != nil {
			return nil, fmt.Errorf("marshal revocation date: %w", err)
		}

		entryExts := make([]pkix.Extension, 0, len(entry.ExtraExtensions)+1)
		if entry.ReasonCode != nil {
			reasonExt, reasonErr := buildReasonCodeExtension(*entry.ReasonCode)
			if reasonErr != nil {
				return nil, reasonErr
			}
			entryExts = append(entryExts, reasonExt)
		}
		entryExts = append(entryExts, entry.ExtraExtensions...)

		extsSequence, err := MarshalExtensionsSequence(entryExts)
		if err != nil {
			return nil, err
		}

		entryDER, err := MarshalSequence(ConcatBytes(serialDER, dateDER, extsSequence))
		if err != nil {
			return nil, err
		}

		entries = append(entries, entryDER)
	}

	return MarshalSequence(ConcatBytes(entries...))
}

// buildCRLExtensions assembles the CRL-level extensions: AKI from the issuer's
// SubjectKeyId, CRLNumber when set, and caller-supplied extras.
func buildCRLExtensions(
	parent *x509.Certificate,
	number *big.Int,
	extra []pkix.Extension,
) ([]pkix.Extension, error) {
	exts := make([]pkix.Extension, 0, len(extra)+2)

	if len(parent.SubjectKeyId) > 0 {
		aki, err := buildAuthorityKeyIdentifierExtension(parent.SubjectKeyId)
		if err != nil {
			return nil, err
		}
		exts = append(exts, aki)
	}

	if number != nil {
		crlNumber, err := buildCRLNumberExtension(number)
		if err != nil {
			return nil, err
		}
		exts = append(exts, crlNumber)
	}

	exts = append(exts, extra...)

	return exts, nil
}

func buildCRLNumberExtension(number *big.Int) (pkix.Extension, error) {
	content, err := asn1.Marshal(number)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshal CRL number: %w", err)
	}

	return pkix.Extension{
		Id:    oidCRLNumber,
		Value: content,
	}, nil
}

func buildReasonCodeExtension(code int) (pkix.Extension, error) {
	content, err := asn1.Marshal(asn1.Enumerated(code))
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("marshal reason code: %w", err)
	}

	return pkix.Extension{
		Id:    oidReasonCode,
		Value: content,
	}, nil
}

// ParseCertificateList parses a DER-encoded X.509 v2 CRL.
func ParseCertificateList(der []byte) (*ParsedCRL, error) {
	var list asn1x.CertificateList

	rest, err := asn1.Unmarshal(der, &list)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("parse CRL: trailing data after CertificateList")
	}

	var tbs asn1x.TBSCertList

	rest, err = asn1.Unmarshal(list.TBS.FullBytes, &tbs)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: tbsCertList: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("parse CRL: trailing data after TBSCertList")
	}

	if tbs.Version != 1 {
		return nil, fmt.Errorf("parse CRL: unsupported version %d (v2 requires 1)", tbs.Version)
	}

	if tbs.ThisUpdate.IsZero() {
		return nil, fmt.Errorf("parse CRL: thisUpdate is missing")
	}

	if !tbs.Signature.Algorithm.Equal(list.SignatureAlgorithm.Algorithm) {
		return nil, fmt.Errorf("parse CRL: signature algorithm mismatch between TBS and CertificateList")
	}

	sigAlgo, err := SignatureAlgorithmByOID(list.SignatureAlgorithm.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	}

	var rdns pkix.RDNSequence
	if _, err = asn1.Unmarshal(tbs.Issuer.FullBytes, &rdns); err != nil {
		return nil, fmt.Errorf("parse CRL: issuer: %w", err)
	}

	var issuer pkix.Name
	issuer.FillFromRDNSequence(&rdns)

	extensions, err := parseExtensions(tbs.CRLExtensions)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: extensions: %w", err)
	}

	revoked := make([]ParsedRevokedCertificate, 0, len(tbs.RevokedCertificates))
	for _, entry := range tbs.RevokedCertificates {
		revoked = append(revoked, ParsedRevokedCertificate{
			SerialNumber:   entry.SerialNumber,
			RevocationDate: entry.RevocationDate,
			Extensions:     entry.Extensions,
		})
	}

	return &ParsedCRL{
		Raw:                   der,
		RawTBS:                list.TBS.FullBytes,
		RawIssuer:             tbs.Issuer.FullBytes,
		Issuer:                issuer,
		ThisUpdate:            tbs.ThisUpdate,
		NextUpdate:            tbs.NextUpdate,
		Revoked:               revoked,
		Extensions:            extensions,
		SignatureAlgorithmOID: list.SignatureAlgorithm.Algorithm,
		SignatureAlgorithm:    sigAlgo,
		Signature:             list.Signature.Bytes,
	}, nil
}

// parseExtensions decodes an optional [tag] EXPLICIT Extensions field.
func parseExtensions(raw asn1.RawValue) ([]pkix.Extension, error) {
	if len(raw.FullBytes) == 0 {
		return nil, nil
	}

	var extensions []pkix.Extension

	rest, err := asn1.Unmarshal(raw.Bytes, &extensions)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("trailing data after Extensions")
	}

	return extensions, nil
}
