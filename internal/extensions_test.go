package internal

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildKeyUsageExtension(t *testing.T) {
	testCases := []struct {
		name  string
		usage x509.KeyUsage
		bit   int
	}{
		{"digitalSignature", x509.KeyUsageDigitalSignature, 0},
		{"contentCommitment", x509.KeyUsageContentCommitment, 1},
		{"keyEncipherment", x509.KeyUsageKeyEncipherment, 2},
		{"dataEncipherment", x509.KeyUsageDataEncipherment, 3},
		{"keyAgreement", x509.KeyUsageKeyAgreement, 4},
		{"certSign", x509.KeyUsageCertSign, 5},
		{"crlSign", x509.KeyUsageCRLSign, 6},
		{"encipherOnly", x509.KeyUsageEncipherOnly, 7},
		{"decipherOnly", x509.KeyUsageDecipherOnly, 8},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			extension, err := buildKeyUsageExtension(testCase.usage)
			require.NoError(t, err)
			assert.Equal(t, oidKeyUsage, extension.Id)
			assert.True(t, extension.Critical)

			var bits asn1.BitString
			_, err = asn1.Unmarshal(extension.Value, &bits)
			require.NoError(t, err)

			assert.Equal(t, testCase.bit+1, bits.BitLength, "key usage must be asserted at its RFC 5280 bit position")

			set := 0
			for i := 0; i < bits.BitLength; i++ {
				set += bits.At(i)
			}
			assert.Equal(t, 1, set, "exactly one key-usage bit must be set")
			assert.Equal(t, 1, bits.At(testCase.bit), "wrong key-usage bit")
		})
	}
}

func TestMarshalExtensionsSequence(t *testing.T) {
	t.Run("empty produces nothing", func(t *testing.T) {
		der, err := MarshalExtensionsSequence(nil)
		require.NoError(t, err)
		assert.Nil(t, der)
	})

	t.Run("single extension round-trips as SEQUENCE OF", func(t *testing.T) {
		extensions := []pkix.Extension{
			{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
				Critical: true,
				Value:    []byte{0x30, 0x00},
			},
		}

		der, err := MarshalExtensionsSequence(extensions)
		require.NoError(t, err)
		require.NotEmpty(t, der)

		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(der, &raw)
		require.NoError(t, err)
		require.Empty(t, rest)
		assert.Equal(t, asn1.TagSequence, raw.Tag)

		var got []pkix.Extension
		_, err = asn1.Unmarshal(der, &got)
		require.NoError(t, err)
		assert.Equal(t, extensions, got)
	})
}

func TestMarshalExplicit(t *testing.T) {
	content := []byte{0x30, 0x00}

	der, err := MarshalExplicit(content, 0)
	require.NoError(t, err)
	require.NotEmpty(t, der)

	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	require.NoError(t, err)
	require.Empty(t, rest)
	assert.Equal(t, asn1.ClassContextSpecific, raw.Class)
	assert.Equal(t, 0, raw.Tag)
	assert.True(t, raw.IsCompound)
	assert.Equal(t, content, raw.Bytes)
}

func TestBuildExtensions(t *testing.T) {
	t.Run("empty produces nothing", func(t *testing.T) {
		der, err := ConvertExtensionsToRawBytes(nil)
		assert.NoError(t, err)
		assert.Nil(t, der, "no extensions must produce nil DER")
	})

	t.Run("non-empty round-trips", func(t *testing.T) {
		extensions := []pkix.Extension{
			{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
				Critical: true,
				Value:    []byte{0x30, 0x00},
			},
		}

		der, err := ConvertExtensionsToRawBytes(extensions)
		require.NoError(t, err)
		assert.NotEmpty(t, der)

		// The result is wrapped in [3] EXPLICIT SEQUENCE OF Extension.
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(der, &raw)
		require.NoError(t, err)
		require.Empty(t, rest)
		assert.Equal(t, asn1.ClassContextSpecific, raw.Class)
		assert.Equal(t, 3, raw.Tag)

		var got []pkix.Extension
		_, err = asn1.Unmarshal(raw.Bytes, &got)
		require.NoError(t, err)
		assert.Len(t, got, len(extensions))
		assert.Equal(t, extensions[0].Id, got[0].Id)
		assert.Equal(t, extensions[0].Critical, got[0].Critical)
		assert.Equal(t, extensions[0].Value, got[0].Value)
	})
}
