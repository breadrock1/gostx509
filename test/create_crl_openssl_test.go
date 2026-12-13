//go:build openssl

package test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/breadrock1/gostx509"
	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/internal"
	"github.com/breadrock1/gostx509/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

func TestOpenSSL_ParsesOurCRL(t *testing.T) {
	requireOpenSSLGOST(t)

	curveOID := x509gost.OIDParamTC26_256A

	curve, err := gostcrypto.CurveByOID(curveOID)
	require.NoError(t, err)

	privRaw, pubRaw, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
	require.NoError(t, err)

	signer, err := internal.BuildSigner(curveOID, privRaw)
	require.NoError(t, err)

	ca, err := gostcert.CreateCertificate(&options.CreateCertificateOptions{
		SerialNumber: big.NewInt(1),
		TTL:          24 * time.Hour,
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "OpenSSL CRL CA",
				Country:      []string{"RU"},
				Organization: []string{"Test"},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    gost.AlgoR341012_256,
				RawPublicKey: pubRaw,
			},
		},
		Issuer: options.IssuerOptions{
			RandReader:    rand.Reader,
			Signer:        signer,
			SignAlgorithm: gost.AlgoR341012_256,
		},
	})
	require.NoError(t, err)

	crl, err := gostcert.CreateCRL(&options.CreateCRLOptions{
		Issuer: options.IssuerOptions{
			RandReader:        rand.Reader,
			Signer:            signer,
			SignAlgorithm:     gost.AlgoR341012_256,
			ParentCertificate: ca.StdCertificate(),
		},
		ThisUpdate: time.Now(),
		Number:     big.NewInt(1),
	})
	require.NoError(t, err)

	dir := t.TempDir()
	caDERPath := filepath.Join(dir, "ca.der")
	caPEMPath := filepath.Join(dir, "ca.pem")
	crlPath := filepath.Join(dir, "crl.der")

	require.NoError(t, os.WriteFile(caDERPath, ca.GetRawCertificate(), 0o600))
	require.NoError(t, os.WriteFile(crlPath, crl.Raw, 0o600))

	runOpenSSL(t, "x509", "-in", caDERPath, "-inform", "DER", "-out", caPEMPath)

	out := runOpenSSL(t, "crl", "-in", crlPath, "-inform", "DER", "-noout", "-issuer", "-verify", "-CAfile", caPEMPath)

	assert.Contains(t, out, "OpenSSL CRL CA", "OpenSSL must read the CRL issuer")
}

// requireOpenSSLGOST skips the test when the available openssl binary cannot
// load the GOST configuration (for example, the system LibreSSL on macOS).
func requireOpenSSLGOST(t *testing.T) {
	t.Helper()

	confPath, err := filepath.Abs(testOpensslGostConf)
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), "openssl", "version")
	cmd.Env = append(os.Environ(), fmt.Sprintf("OPENSSL_CONF=%s", confPath))

	out, err := cmd.CombinedOutput()
	// Some builds (e.g. macOS LibreSSL) print the configuration error but still
	// exit with status 0, so the output must be inspected as well.
	if err != nil || bytes.Contains(out, []byte("failed to load configuration")) {
		if os.Getenv("GOST_REQUIRE_OPENSSL") == "1" {
			t.Fatalf("OpenSSL with GOST support is required: %v: %s", err, out)
		}

		t.Skipf("OpenSSL with GOST support is not available: %v: %s", err, out)
	}
}

func runOpenSSL(t *testing.T, args ...string) string {
	t.Helper()

	confPath, err := filepath.Abs(testOpensslGostConf)
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), "openssl", args...)
	cmd.Env = append(os.Environ(), fmt.Sprintf("OPENSSL_CONF=%s", confPath))

	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "openssl %v failed: %s", args, out)

	return string(out)
}
