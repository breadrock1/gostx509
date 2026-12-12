package options

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateCRLOptionsBuildIssuerRequiresParent(t *testing.T) {
	opts := &CreateCRLOptions{
		Issuer: IssuerOptions{
			RandReader: rand.Reader,
		},
	}

	_, err := opts.BuildIssuer()
	require.Error(t, err, "CRL issuance must require a parent certificate")
}

func TestCreateCRLOptionsBuildRevokedCertificates(t *testing.T) {
	date := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	reason := 1

	opts := &CreateCRLOptions{
		Revoked: []RevokedCertificate{
			{SerialNumber: big.NewInt(1), RevocationDate: date, ReasonCode: &reason},
			{SerialNumber: big.NewInt(2), RevocationDate: date},
		},
	}

	entries, err := opts.BuildRevokedCertificates()
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, big.NewInt(1), entries[0].SerialNumber)
	assert.Equal(t, &reason, entries[0].ReasonCode)
}

func TestCreateCRLOptionsBuildRevokedCertificatesWrapsIndex(t *testing.T) {
	opts := &CreateCRLOptions{
		Revoked: []RevokedCertificate{
			{SerialNumber: big.NewInt(1), RevocationDate: time.Now()},
			{SerialNumber: nil, RevocationDate: time.Now()},
		},
	}

	_, err := opts.BuildRevokedCertificates()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "revoked certificate 1")
}

func TestCreateCRLOptionsBuildIssuerWithParent(t *testing.T) {
	opts := &CreateCRLOptions{
		Issuer: IssuerOptions{
			RandReader:        rand.Reader,
			ParentCertificate: &x509.Certificate{},
		},
	}

	// A nil signer must still be rejected by models validation.
	_, err := opts.BuildIssuer()
	require.Error(t, err)
}
