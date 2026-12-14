package gostx509

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal"
	"github.com/breadrock1/gostx509/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

const (
	rfc9215CRLPath  = "test/resources/rfc9215/crl_tc26_256a.der"
	rfc9215CertPath = "test/resources/rfc9215/cert_tc26_256a.der"
)

type crlTestCA struct {
	cert   *Certificate
	signer *internal.Signer
	curve  asn1.ObjectIdentifier
	algo   gost.GOSTAlgorithm
}

func newCRLTestCA(t *testing.T, curveOID asn1.ObjectIdentifier, algo gost.GOSTAlgorithm) crlTestCA {
	t.Helper()

	pub, priv, err := generateEphemeralKey(curveOID)
	require.NoError(t, err)

	signer, err := internal.BuildSigner(curveOID, priv)
	require.NoError(t, err)

	cert, err := CreateCertificate(&options.CreateCertificateOptions{
		SerialNumber: big.NewInt(1),
		TTL:          24 * time.Hour,
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "Test CA",
				Country:      []string{"RU"},
				Organization: []string{testOrganization},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    algo,
				RawPublicKey: pub,
			},
		},
		Issuer: options.IssuerOptions{
			RandReader:    rand.Reader,
			Signer:        signer,
			SignAlgorithm: algo,
		},
	})
	require.NoError(t, err)

	return crlTestCA{cert: cert, signer: signer, curve: curveOID, algo: algo}
}

func (ca crlTestCA) createCRL(t *testing.T, opts *options.CreateCRLOptions) *CRL {
	t.Helper()

	opts.Issuer = options.IssuerOptions{
		RandReader:        rand.Reader,
		Signer:            ca.signer,
		SignAlgorithm:     ca.algo,
		ParentCertificate: ca.cert.StdCertificate(),
	}

	crl, err := CreateCRL(opts)
	require.NoError(t, err)

	return crl
}

func TestCRLRoundTrip(t *testing.T) {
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

			testCA := newCRLTestCA(t, testCase.curve, testCase.algo)

			thisUpdate := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			reason := 1
			serial := big.NewInt(42)

			crl := testCA.createCRL(t, &options.CreateCRLOptions{
				ThisUpdate: thisUpdate,
				NextUpdate: thisUpdate.Add(24 * time.Hour),
				Number:     big.NewInt(3),
				Revoked: []options.RevokedCertificate{
					{
						SerialNumber:   serial,
						RevocationDate: thisUpdate,
						ReasonCode:     &reason,
					},
				},
			})

			parsed, err := ParseCRL(crl.Raw)
			require.NoError(t, err)

			assert.Equal(t, thisUpdate, parsed.ThisUpdate)
			assert.Equal(t, thisUpdate.Add(24*time.Hour), parsed.NextUpdate)
			assert.Equal(t, big.NewInt(3), parsed.Number)
			assert.Equal(t, testCase.algo, parsed.SignatureAlgorithm)
			require.Len(t, parsed.RevokedCertificates, 1)
			assert.Equal(t, serial, parsed.RevokedCertificates[0].SerialNumber)
			require.NotNil(t, parsed.RevokedCertificates[0].ReasonCode)
			assert.Equal(t, reason, *parsed.RevokedCertificates[0].ReasonCode)

			require.NoError(t, parsed.Verify(testCA.cert))

			entry, revoked := parsed.IsRevoked(serial)
			assert.True(t, revoked)
			assert.Equal(t, serial, entry.SerialNumber)

			_, revoked = parsed.IsRevoked(big.NewInt(999))
			assert.False(t, revoked)
		})
	}
}

func TestCRLMinimalFields(t *testing.T) {
	t.Parallel()

	ca := newCRLTestCA(t, x509gost.OIDParamTC26_256A, gost.AlgoR341012_256)

	crl := ca.createCRL(t, &options.CreateCRLOptions{
		ThisUpdate: time.Now(),
	})

	assert.True(t, crl.NextUpdate.IsZero(), "nextUpdate must be absent")
	assert.Nil(t, crl.Number, "CRLNumber must be absent")
	assert.Empty(t, crl.RevokedCertificates, "no entries expected")
	assert.Nil(t, findCRLExtension(crl.Extensions, asn1.ObjectIdentifier{2, 5, 29, 20}),
		"CRLNumber extension must be absent")
}

func TestCRLVerifyWithWrongIssuer(t *testing.T) {
	t.Parallel()

	ca := newCRLTestCA(t, x509gost.OIDParamTC26_256A, gost.AlgoR341012_256)
	otherCA := newCRLTestCA(t, x509gost.OIDParamTC26_256A, gost.AlgoR341012_256)

	crl := ca.createCRL(t, &options.CreateCRLOptions{ThisUpdate: time.Now()})

	require.NoError(t, crl.Verify(ca.cert))
	require.Error(t, crl.Verify(otherCA.cert))
}

func TestCRLVerifyRejectsUnknownAlgorithm(t *testing.T) {
	t.Parallel()

	testCA := newCRLTestCA(t, x509gost.OIDParamTC26_256A, gost.AlgoR341012_256)
	crl := testCA.createCRL(t, &options.CreateCRLOptions{ThisUpdate: time.Now()})

	parsed, err := ParseCRL(crl.Raw)
	require.NoError(t, err)
	parsed.SignatureAlgorithm = gost.AlgoUnknown

	require.ErrorContains(t, parsed.Verify(testCA.cert), "unknown GOST signature algorithm")
}

func TestCRLReferenceVector(t *testing.T) {
	t.Parallel()

	crlDER, err := os.ReadFile(rfc9215CRLPath)
	require.NoError(t, err)

	certDER, err := os.ReadFile(rfc9215CertPath)
	require.NoError(t, err)

	refCert, err := ParseCertificate(certDER)
	require.NoError(t, err)

	crl, err := ParseCRL(crlDER)
	require.NoError(t, err)

	assert.Equal(t, "Example", crl.Issuer.CommonName)
	assert.Equal(t, 2014, crl.ThisUpdate.Year())
	assert.Equal(t, 2014, crl.NextUpdate.Year())
	assert.Empty(t, crl.RevokedCertificates)
	assert.Empty(t, crl.Extensions)

	require.NoError(t, crl.Verify(refCert), "RFC 9215 CRL must verify with its certificate")
}

func findCRLExtension(exts []pkix.Extension, oid asn1.ObjectIdentifier) *pkix.Extension {
	for i := range exts {
		if exts[i].Id.Equal(oid) {
			return &exts[i]
		}
	}

	return nil
}
