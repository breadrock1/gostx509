package internal

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/breadrock1/gostx509/internal/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

const testOrganization = "Test"

func newCRLTestIssuer(
	t *testing.T,
	curveOID asn1.ObjectIdentifier,
	subjectKeyID []byte,
) *models.Issuer {
	t.Helper()

	curve, err := gostcrypto.CurveByOID(curveOID)
	require.NoError(t, err)

	privRaw, _, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
	require.NoError(t, err)

	signer, err := BuildSigner(curveOID, privRaw)
	require.NoError(t, err)

	parent := &x509.Certificate{
		Subject: pkix.Name{
			CommonName:   "Test CA",
			Country:      []string{"RU"},
			Organization: []string{testOrganization},
		},
		SubjectKeyId: subjectKeyID,
	}

	issuer, err := models.CreateIssuer(rand.Reader, signer, x509gost.AlgoR341012_256, parent)
	require.NoError(t, err)

	return issuer
}

func TestCertificateListMinimal(t *testing.T) {
	t.Parallel()

	issuer := newCRLTestIssuer(t, x509gost.OIDParamTC26_256A, nil)

	thisUpdate := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	info, err := models.CreateCRLInformation(thisUpdate, time.Time{}, nil)
	require.NoError(t, err)

	der, err := BuildCertificateList(issuer, info, nil, nil)
	require.NoError(t, err)

	parsed, err := ParseCertificateList(der)
	require.NoError(t, err)

	assert.Equal(t, thisUpdate, parsed.ThisUpdate)
	assert.True(t, parsed.NextUpdate.IsZero(), "nextUpdate must be absent")
	assert.Empty(t, parsed.Revoked)
	assert.Empty(t, parsed.Extensions, "no extensions must be written")
	assert.Equal(t, x509gost.AlgoR341012_256, parsed.SignatureAlgorithm)
	assert.Equal(t, "Test CA", parsed.Issuer.CommonName)

	pubRaw := issuer.Signer.Public().([]byte)
	valid, err := VerifyGOST(
		x509gost.OIDParamTC26_256A,
		pubRaw,
		parsed.SignatureAlgorithm,
		parsed.RawTBS,
		parsed.Signature,
	)
	require.NoError(t, err)
	assert.True(t, valid, "CRL signature must verify")
}

func TestCertificateListWithEntriesAndExtensions(t *testing.T) {
	t.Parallel()

	issuer := newCRLTestIssuer(t, x509gost.OIDParamTC26_256A, []byte{0xAA, 0xBB})

	thisUpdate := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	nextUpdate := thisUpdate.Add(24 * time.Hour)
	reason := 1

	info, err := models.CreateCRLInformation(thisUpdate, nextUpdate, big.NewInt(7))
	require.NoError(t, err)

	entry, err := models.CreateRevokedCertificate(big.NewInt(42), thisUpdate, &reason, nil)
	require.NoError(t, err)

	der, err := BuildCertificateList(issuer, info, []models.RevokedCertificate{entry}, nil)
	require.NoError(t, err)

	parsed, err := ParseCertificateList(der)
	require.NoError(t, err)

	assert.Equal(t, thisUpdate, parsed.ThisUpdate)
	assert.Equal(t, nextUpdate, parsed.NextUpdate)
	require.Len(t, parsed.Revoked, 1)
	assert.Equal(t, big.NewInt(42), parsed.Revoked[0].SerialNumber)
	assert.Equal(t, thisUpdate, parsed.Revoked[0].RevocationDate)

	// AuthorityKeyIdentifier and CRLNumber must be present.
	assert.NotNil(t, findExtension(parsed.Extensions, oidAuthorityKeyIdentifier))
	assert.NotNil(t, findExtension(parsed.Extensions, oidCRLNumber))

	// The reasonCode entry extension must carry ENUMERATED 1.
	reasonExt := findExtension(parsed.Revoked[0].Extensions, oidReasonCode)
	require.NotNil(t, reasonExt)
	var code asn1.Enumerated
	_, err = asn1.Unmarshal(reasonExt.Value, &code)
	require.NoError(t, err)
	assert.Equal(t, asn1.Enumerated(1), code)
}

func TestCertificateListGeneralizedTime(t *testing.T) {
	t.Parallel()

	issuer := newCRLTestIssuer(t, x509gost.OIDParamTC26_256A, nil)

	thisUpdate := time.Date(2055, 1, 1, 12, 0, 0, 0, time.UTC)
	info, err := models.CreateCRLInformation(thisUpdate, thisUpdate.Add(time.Hour), big.NewInt(1))
	require.NoError(t, err)

	der, err := BuildCertificateList(issuer, info, nil, nil)
	require.NoError(t, err)

	parsed, err := ParseCertificateList(der)
	require.NoError(t, err)
	assert.Equal(t, 2055, parsed.ThisUpdate.Year())
	assert.Equal(t, 2055, parsed.NextUpdate.Year())

	assert.True(t, bytes.Contains(parsed.RawTBS, []byte{0x18, 0x0F}),
		"dates after 2049 must use GeneralizedTime (tag 0x18, length 15)")
}

func TestParseCertificateListRejectsTrailingData(t *testing.T) {
	t.Parallel()

	issuer := newCRLTestIssuer(t, x509gost.OIDParamTC26_256A, nil)
	info, err := models.CreateCRLInformation(time.Now(), time.Time{}, nil)
	require.NoError(t, err)

	der, err := BuildCertificateList(issuer, info, nil, nil)
	require.NoError(t, err)

	_, err = ParseCertificateList(append(der, 0x00))
	require.Error(t, err)
}

func TestParseCertificateListRejectsUnknownSignatureOID(t *testing.T) {
	t.Parallel()

	issuer := newCRLTestIssuer(t, x509gost.OIDParamTC26_256A, nil)
	info, err := models.CreateCRLInformation(time.Now(), time.Time{}, nil)
	require.NoError(t, err)

	der, err := BuildCertificateList(issuer, info, nil, nil)
	require.NoError(t, err)

	knownOID := []byte{0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x03, 0x02}
	unknownOID := []byte{0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x03, 0x7F}
	mutated := bytes.ReplaceAll(der, knownOID, unknownOID)
	require.NotEqual(t, der, mutated)

	_, err = ParseCertificateList(mutated)
	require.Error(t, err)
}

func TestParseCertificateListRejectsWrongVersion(t *testing.T) {
	t.Parallel()

	issuer := newCRLTestIssuer(t, x509gost.OIDParamTC26_256A, nil)
	info, err := models.CreateCRLInformation(time.Now(), time.Time{}, nil)
	require.NoError(t, err)

	der, err := BuildCertificateList(issuer, info, nil, nil)
	require.NoError(t, err)

	mutated := bytes.Replace(der, []byte{0x02, 0x01, 0x01}, []byte{0x02, 0x01, 0x02}, 1)
	require.NotEqual(t, der, mutated)

	_, err = ParseCertificateList(mutated)
	require.Error(t, err)
}

func findExtension(exts []pkix.Extension, oid asn1.ObjectIdentifier) *pkix.Extension {
	for i := range exts {
		if exts[i].Id.Equal(oid) {
			return &exts[i]
		}
	}

	return nil
}
