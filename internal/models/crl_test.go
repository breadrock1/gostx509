package models

import (
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testDate = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
)

func TestCreateCRLInformation(t *testing.T) {
	t.Run("defaults this update", func(t *testing.T) {
		info, err := CreateCRLInformation(time.Time{}, time.Time{}, nil)
		require.NoError(t, err)
		assert.False(t, info.ThisUpdate.IsZero(), "thisUpdate must default to now")
		assert.True(t, info.NextUpdate.IsZero(), "nextUpdate must stay absent")
	})

	t.Run("next update after this update", func(t *testing.T) {
		info, err := CreateCRLInformation(testDate, testDate.Add(time.Hour), big.NewInt(0))
		require.NoError(t, err)
		assert.Equal(t, testDate, info.ThisUpdate)
		assert.Equal(t, testDate.Add(time.Hour), info.NextUpdate)
		assert.Equal(t, big.NewInt(0), info.Number)
	})

	t.Run("next update equal to this update", func(t *testing.T) {
		_, err := CreateCRLInformation(testDate, testDate, nil)
		require.Error(t, err)
	})

	t.Run("next update before this update", func(t *testing.T) {
		_, err := CreateCRLInformation(testDate, testDate.Add(-time.Minute), nil)
		require.Error(t, err)
	})

	t.Run("negative number", func(t *testing.T) {
		_, err := CreateCRLInformation(testDate, time.Time{}, big.NewInt(-1))
		require.Error(t, err)
	})
}

func TestCreateRevokedCertificate(t *testing.T) {
	serial := big.NewInt(42)

	t.Run("valid without reason", func(t *testing.T) {
		entry, err := CreateRevokedCertificate(serial, testDate, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, serial, entry.SerialNumber)
		assert.Equal(t, testDate, entry.RevocationDate)
		assert.Nil(t, entry.ReasonCode)
	})

	t.Run("valid reason codes", func(t *testing.T) {
		for _, code := range []int{0, 1, 6, 8, 10} {
			reason := code
			_, err := CreateRevokedCertificate(serial, testDate, &reason, nil)
			require.NoErrorf(t, err, "reason code %d must be accepted", code)
		}
	})

	t.Run("reserved reason code", func(t *testing.T) {
		reason := 7
		_, err := CreateRevokedCertificate(serial, testDate, &reason, nil)
		require.ErrorIs(t, err, ErrInvalidReasonCode)
	})

	t.Run("out of range reason code", func(t *testing.T) {
		reason := 11
		_, err := CreateRevokedCertificate(serial, testDate, &reason, nil)
		require.ErrorIs(t, err, ErrInvalidReasonCode)
	})

	t.Run("nil serial", func(t *testing.T) {
		_, err := CreateRevokedCertificate(nil, testDate, nil, nil)
		require.Error(t, err)
	})

	t.Run("zero revocation date", func(t *testing.T) {
		_, err := CreateRevokedCertificate(serial, time.Time{}, nil, nil)
		require.Error(t, err)
	})
}
