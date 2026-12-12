package options

import (
	"crypto"
	"crypto/rand"
	"io"
	"testing"

	"github.com/breadrock1/gostx509/gost"
	"github.com/stretchr/testify/require"
)

type testSigner struct{}

func (testSigner) Public() crypto.PublicKey { return nil }

func (testSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func TestSignerOptionsBuildIssuer(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		opts := &SignerOptions{
			RandReader:    rand.Reader,
			Signer:        testSigner{},
			SignAlgorithm: gost.AlgoR341012_256,
		}

		issuer, err := opts.BuildIssuer()
		require.NoError(t, err)
		require.NotNil(t, issuer)
	})

	t.Run("nil rand reader", func(t *testing.T) {
		opts := &SignerOptions{
			Signer:        testSigner{},
			SignAlgorithm: gost.AlgoR341012_256,
		}

		_, err := opts.BuildIssuer()
		require.Error(t, err)
	})

	t.Run("nil signer", func(t *testing.T) {
		opts := &SignerOptions{
			RandReader:    rand.Reader,
			SignAlgorithm: gost.AlgoR341012_256,
		}

		_, err := opts.BuildIssuer()
		require.Error(t, err)
	})

	t.Run("forbidden algorithm", func(t *testing.T) {
		opts := &SignerOptions{
			RandReader:    rand.Reader,
			Signer:        testSigner{},
			SignAlgorithm: gost.AlgoR341001,
		}

		_, err := opts.BuildIssuer()
		require.Error(t, err)
	})
}
