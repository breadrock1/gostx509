//go:build openssl

package test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/breadrock1/gostx509"
	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal"
	"github.com/breadrock1/gostx509/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

func TestOpenSSL_ParsesOurCSR(t *testing.T) {
	requireOpenSSLGOST(t)

	curveOID := x509gost.OIDParamTC26_256A

	curve, err := gostcrypto.CurveByOID(curveOID)
	require.NoError(t, err)

	privRaw, pubRaw, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
	require.NoError(t, err)

	signer, err := internal.BuildSigner(curveOID, privRaw)
	require.NoError(t, err)

	csr, err := gostcert.CreateCertificateRequest(&options.CreateCertificateRequestOptions{
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "OpenSSL CSR",
				Country:      []string{"RU"},
				Organization: []string{"Test"},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    gost.AlgoR341012_256,
				RawPublicKey: pubRaw,
			},
		},
		Signer: options.SignerOptions{
			RandReader:    rand.Reader,
			Signer:        signer,
			SignAlgorithm: gost.AlgoR341012_256,
		},
	})
	require.NoError(t, err)

	csrPath := filepath.Join(t.TempDir(), "request.der")
	require.NoError(t, os.WriteFile(csrPath, csr.Raw, 0o600))

	out := runOpenSSL(t, "req", "-in", csrPath, "-inform", "DER", "-noout", "-subject", "-verify")

	assert.Contains(t, out, "OpenSSL CSR", "OpenSSL must read the CSR subject")
}
