package gostx509

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"testing"

	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal"
	"github.com/breadrock1/gostx509/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

const rfc9215CSRPath = "test/resources/rfc9215/csr_tc26_256a.der"

func newCSROptions(
	t *testing.T,
	curveOID asn1.ObjectIdentifier,
	algo gost.GOSTAlgorithm,
	attrs []options.Attribute,
	requested []pkix.Extension,
) *options.CreateCertificateRequestOptions {
	t.Helper()

	pub, priv, err := generateEphemeralKey(curveOID)
	require.NoError(t, err)

	signer, err := internal.BuildSigner(curveOID, priv)
	require.NoError(t, err)

	return &options.CreateCertificateRequestOptions{
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "CSR Test",
				Country:      []string{"RU"},
				Organization: []string{testOrganization},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    algo,
				RawPublicKey: pub,
			},
		},
		Signer: options.SignerOptions{
			RandReader:    rand.Reader,
			Signer:        signer,
			SignAlgorithm: algo,
		},
		Attributes:          attrs,
		RequestedExtensions: requested,
	}
}

func TestCertificateRequestRoundTrip(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		curve asn1.ObjectIdentifier
		algo  gost.GOSTAlgorithm
	}{
		{"tc26_256a", x509gost.OIDParamTC26_256A, gost.AlgoR341012_256},
		{"tc26_512a", x509gost.OIDParamTC26_512A, gost.AlgoR341012_512},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			csr, err := CreateCertificateRequest(newCSROptions(t, testCase.curve, testCase.algo, nil, nil))
			require.NoError(t, err)

			parsed, err := ParseCertificateRequest(csr.Raw)
			require.NoError(t, err)

			assert.Equal(t, "CSR Test", parsed.Subject.CommonName)
			assert.Equal(t, testCase.algo, parsed.PublicKey.Algorithm)
			assert.Equal(t, testCase.curve, parsed.PublicKey.CurveOID)
			assert.Equal(t, testCase.algo, parsed.SignatureAlgorithm)
			assert.Empty(t, parsed.Attributes)
			assert.Empty(t, parsed.Extensions)
			assert.True(t, bytes.HasSuffix(parsed.RawTBS, []byte{0xA0, 0x00}),
				"empty attributes must be encoded as A0 00")

			require.NoError(t, parsed.Verify())
		})
	}
}

func TestCertificateRequestRequestedExtensions(t *testing.T) {
	t.Parallel()

	requested := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0x00}},
	}

	csr, err := CreateCertificateRequest(newCSROptions(
		t,
		x509gost.OIDParamTC26_256A,
		gost.AlgoR341012_256,
		nil,
		requested,
	))
	require.NoError(t, err)

	require.Len(t, csr.Extensions, 1)
	assert.Equal(t, requested[0].Id, csr.Extensions[0].Id)
	assert.Equal(t, requested[0].Value, csr.Extensions[0].Value)
	require.NoError(t, csr.Verify())
}

func TestCertificateRequestArbitraryAttribute(t *testing.T) {
	t.Parallel()

	value, err := asn1.Marshal([]byte("value"))
	require.NoError(t, err)

	attrs := []options.Attribute{
		{
			Type:   asn1.ObjectIdentifier{1, 2, 3, 4},
			Values: []asn1.RawValue{{FullBytes: value}},
		},
	}

	csr, err := CreateCertificateRequest(newCSROptions(
		t,
		x509gost.OIDParamTC26_256A,
		gost.AlgoR341012_256,
		attrs,
		nil,
	))
	require.NoError(t, err)

	require.Len(t, csr.Attributes, 1)
	assert.Equal(t, attrs[0].Type, csr.Attributes[0].Type)
	require.Len(t, csr.Attributes[0].Values, 1)
	assert.Equal(t, attrs[0].Values[0].FullBytes, csr.Attributes[0].Values[0].FullBytes)
	require.NoError(t, csr.Verify())
}

func TestCertificateRequestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()

	csr, err := CreateCertificateRequest(newCSROptions(
		t,
		x509gost.OIDParamTC26_256A,
		gost.AlgoR341012_256,
		nil,
		nil,
	))
	require.NoError(t, err)
	require.NoError(t, csr.Verify())

	tamperedInfo := *csr
	tamperedInfo.RawTBS = append([]byte(nil), csr.RawTBS...)
	tamperedInfo.RawTBS[len(tamperedInfo.RawTBS)-1] ^= 0xFF
	require.Error(t, tamperedInfo.Verify(), "tampered tbs must fail verification")

	tamperedSignature := *csr
	tamperedSignature.signature = append([]byte(nil), csr.signature...)
	tamperedSignature.signature[0] ^= 0xFF
	require.Error(t, tamperedSignature.Verify(), "tampered signature must fail verification")
}

func TestCertificateRequestVerifyRejectsUnknownAlgorithm(t *testing.T) {
	t.Parallel()

	request := &CertificateRequest{SignatureAlgorithm: gost.AlgoUnknown}

	require.ErrorContains(t, request.Verify(), "unknown GOST signature algorithm")
}

func TestCertificateRequestReferenceVector(t *testing.T) {
	t.Parallel()

	der, err := os.ReadFile(rfc9215CSRPath)
	require.NoError(t, err)

	csr, err := ParseCertificateRequest(der)
	require.NoError(t, err)

	assert.Equal(t, "Example", csr.Subject.CommonName)
	assert.Equal(t, gost.AlgoR341012_256, csr.SignatureAlgorithm)
	assert.Equal(t, x509gost.OIDParamTC26_256A, csr.PublicKey.CurveOID)
	assert.Empty(t, csr.Attributes)
	assert.Empty(t, csr.Extensions)

	require.NoError(t, csr.Verify(), "RFC 9215 CSR must verify")
}

func TestCreateCertificateRequestRejectsDuplicateExtensionRequest(t *testing.T) {
	t.Parallel()

	attrs := []options.Attribute{
		{
			Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14},
			Values: []asn1.RawValue{{FullBytes: []byte{0x30, 0x00}}},
		},
	}

	requested := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0x00}},
	}

	_, err := CreateCertificateRequest(newCSROptions(
		t,
		x509gost.OIDParamTC26_256A,
		gost.AlgoR341012_256,
		attrs,
		requested,
	))
	require.Error(t, err)
}
