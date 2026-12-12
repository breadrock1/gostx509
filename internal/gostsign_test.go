package internal

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

func TestSignVerifyGOST(t *testing.T) {
	curveOID := x509gost.OIDParamTC26_256A
	curve, err := gostcrypto.CurveByOID(curveOID)
	require.NoError(t, err)

	privRaw, pubRaw, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
	require.NoError(t, err)

	signer, err := BuildSigner(curveOID, privRaw)
	require.NoError(t, err)

	payload := []byte("payload")

	sig, err := SignGOST(rand.Reader, signer, x509gost.AlgoR341012_256, payload)
	require.NoError(t, err)
	assert.Len(t, sig, 64, "256-bit GOST signature must be 64 bytes")

	valid, err := VerifyGOST(curveOID, pubRaw, x509gost.AlgoR341012_256, payload, sig)
	require.NoError(t, err)
	assert.True(t, valid, "signature must verify over the original payload")

	valid, err = VerifyGOST(curveOID, pubRaw, x509gost.AlgoR341012_256, []byte("tampered"), sig)
	require.NoError(t, err)
	assert.False(t, valid, "signature must not verify over tampered data")
}
