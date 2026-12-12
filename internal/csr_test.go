package internal

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/breadrock1/gostx509/internal/asn1x"
	"github.com/breadrock1/gostx509/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

const (
	csrReferencePath  = "../test/resources/rfc9215/csr_tc26_256a.der"
	csrForbiddenPath  = "../test/resources/rfc9215/csr_tc26_512test.der"
	csrCryptoProAPath = "../test/resources/rfc9215/csr_cryptopro_a.der"
	csrTestCommonName = "CSR Test"
)

func newCSRTestSubject(
	t *testing.T,
	curveOID asn1.ObjectIdentifier,
	algo x509gost.GOSTAlgorithm,
) (*models.Subject, []byte) {
	t.Helper()

	curve, err := gostcrypto.CurveByOID(curveOID)
	require.NoError(t, err)

	privRaw, pubRaw, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
	require.NoError(t, err)

	info, err := models.CreateSubjectInformation(csrTestCommonName, []string{"RU"}, []string{testOrganization})
	require.NoError(t, err)

	pub, err := models.CreateSubjectPublicKey(curveOID, algo, pubRaw)
	require.NoError(t, err)

	return models.CreateSubject(info, pub), privRaw
}

func newCSRTestIssuer(t *testing.T, curveOID asn1.ObjectIdentifier, privRaw []byte) *models.Issuer {
	t.Helper()

	signer, err := BuildSigner(curveOID, privRaw)
	require.NoError(t, err)

	issuer, err := models.CreateIssuer(rand.Reader, signer, x509gost.AlgoR341012_256, nil)
	require.NoError(t, err)

	return issuer
}

func TestBuildAttributesEmpty(t *testing.T) {
	t.Parallel()

	content, err := BuildAttributes(nil, nil)
	require.NoError(t, err)
	assert.Nil(t, content)
}

func TestBuildAttributesSorted(t *testing.T) {
	t.Parallel()

	attrA := asn1x.Attribute{
		Type:   asn1.ObjectIdentifier{1, 2, 3, 4},
		Values: []asn1.RawValue{{FullBytes: []byte{0x05, 0x00}}},
	}
	attrB := asn1x.Attribute{
		Type:   asn1.ObjectIdentifier{1, 2, 3, 5},
		Values: []asn1.RawValue{{FullBytes: []byte{0x05, 0x00}}},
	}

	derA, err := asn1.Marshal(attrA)
	require.NoError(t, err)
	derB, err := asn1.Marshal(attrB)
	require.NoError(t, err)

	want := ConcatBytes(derA, derB)
	if bytes.Compare(derB, derA) < 0 {
		want = ConcatBytes(derB, derA)
	}

	got, err := BuildAttributes([]asn1x.Attribute{attrB, attrA}, nil)
	require.NoError(t, err)
	assert.Equal(t, want, got, "attributes must be DER-sorted")
}

func TestBuildAttributesRejectsDuplicateExtensionRequest(t *testing.T) {
	t.Parallel()

	attr := asn1x.Attribute{
		Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14},
		Values: []asn1.RawValue{{FullBytes: []byte{0x30, 0x00}}},
	}

	requested := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0x00}},
	}

	_, err := BuildAttributes([]asn1x.Attribute{attr}, requested)
	require.Error(t, err)
}

func TestCertificateRequestEmptyAttributes(t *testing.T) {
	t.Parallel()

	subject, privRaw := newCSRTestSubject(t, x509gost.OIDParamTC26_256A, x509gost.AlgoR341012_256)
	issuer := newCSRTestIssuer(t, x509gost.OIDParamTC26_256A, privRaw)

	attributes, err := BuildAttributes(nil, nil)
	require.NoError(t, err)

	der, err := BuildCertificateRequest(issuer, subject, attributes)
	require.NoError(t, err)

	parsed, err := ParseCertificateRequest(der)
	require.NoError(t, err)

	assert.Equal(t, 0, parsed.Version)
	assert.Equal(t, csrTestCommonName, parsed.Subject.CommonName)
	assert.Empty(t, parsed.Attributes)
	assert.Empty(t, parsed.Extensions)
	assert.True(t, bytes.HasSuffix(parsed.RawInfo, []byte{0xA0, 0x00}),
		"empty attributes must be encoded as A0 00")

	valid, err := VerifyGOST(
		parsed.PublicKey.CurveOID,
		parsed.PublicKey.RawPublicKey,
		parsed.SignatureAlgorithm,
		parsed.RawInfo,
		parsed.Signature,
	)
	require.NoError(t, err)
	assert.True(t, valid)
}

func TestCertificateRequestExtensionRequest(t *testing.T) {
	t.Parallel()

	subject, privRaw := newCSRTestSubject(t, x509gost.OIDParamTC26_256A, x509gost.AlgoR341012_256)
	issuer := newCSRTestIssuer(t, x509gost.OIDParamTC26_256A, privRaw)

	requested := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0x00}},
	}

	attributes, err := BuildAttributes(nil, requested)
	require.NoError(t, err)

	der, err := BuildCertificateRequest(issuer, subject, attributes)
	require.NoError(t, err)

	parsed, err := ParseCertificateRequest(der)
	require.NoError(t, err)
	require.Len(t, parsed.Extensions, 1)
	assert.Equal(t, requested[0].Id, parsed.Extensions[0].Id)
	assert.Equal(t, requested[0].Value, parsed.Extensions[0].Value)
}

func TestParseCertificateRequestReferenceVector(t *testing.T) {
	t.Parallel()

	der, err := os.ReadFile(csrReferencePath)
	require.NoError(t, err)

	parsed, err := ParseCertificateRequest(der)
	require.NoError(t, err)

	assert.Equal(t, 0, parsed.Version)
	assert.Equal(t, "Example", parsed.Subject.CommonName)
	assert.Equal(t, x509gost.OIDParamTC26_256A, parsed.PublicKey.CurveOID)
	assert.Equal(t, x509gost.AlgoR341012_256, parsed.PublicKey.Algorithm)
	assert.Equal(t, x509gost.AlgoR341012_256, parsed.SignatureAlgorithm)
	assert.Empty(t, parsed.Attributes)
	assert.Empty(t, parsed.Extensions)

	valid, err := VerifyGOST(
		parsed.PublicKey.CurveOID,
		parsed.PublicKey.RawPublicKey,
		parsed.SignatureAlgorithm,
		parsed.RawInfo,
		parsed.Signature,
	)
	require.NoError(t, err)
	assert.True(t, valid, "RFC 9215 CSR signature must verify")
}

func TestParseCertificateRequestRejectsForbiddenCurve(t *testing.T) {
	t.Parallel()

	der, err := os.ReadFile(csrForbiddenPath)
	require.NoError(t, err)

	_, err = ParseCertificateRequest(der)
	require.ErrorIs(t, err, models.ErrForbidden)
}

func TestParseCertificateRequestRejectsCryptoProA(t *testing.T) {
	t.Parallel()

	der, err := os.ReadFile(csrCryptoProAPath)
	require.NoError(t, err)

	_, err = ParseCertificateRequest(der)
	require.ErrorIs(t, err, models.ErrForbidden)
}

func TestParseCertificateRequestRejectsTrailingData(t *testing.T) {
	t.Parallel()

	der, err := os.ReadFile(csrReferencePath)
	require.NoError(t, err)

	_, err = ParseCertificateRequest(append(der, 0x00))
	require.Error(t, err)
}

func TestParseCertificateRequestRejectsWrongVersion(t *testing.T) {
	t.Parallel()

	der, err := os.ReadFile(csrReferencePath)
	require.NoError(t, err)

	mutated := bytes.Replace(der, []byte{0x02, 0x01, 0x00}, []byte{0x02, 0x01, 0x01}, 1)
	require.NotEqual(t, der, mutated)

	_, err = ParseCertificateRequest(mutated)
	require.Error(t, err)
}
