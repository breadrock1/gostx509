package signer_test

import (
	"crypto/rand"
	"testing"

	"github.com/breadrock1/gostx509/examples/internal/signer"
	"github.com/breadrock1/gostx509/gost"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto"
)

func TestGenerateSignVerify(t *testing.T) {
	s, pub, err := signer.Generate(gost.OIDParamTC26_256A)
	require.NoError(t, err)
	require.Len(t, pub, 64)
	require.Equal(t, pub, s.Public())

	curve, err := gostcrypto.CurveByOID(gost.OIDParamTC26_256A)
	require.NoError(t, err)

	// The signer contract receives the digest as a little-endian integer.
	digest := reverse(gostcrypto.Streebog256([]byte("gostcert example signer")))

	sig, err := s.Sign(rand.Reader, digest, nil)
	require.NoError(t, err)

	ok, err := gostcrypto.VerifyDigestOnCurve(curve, pub, digest, sig)
	require.NoError(t, err)
	require.True(t, ok)
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}
