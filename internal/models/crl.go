package models

import (
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// ErrInvalidReasonCode is returned when a revocation reason code is outside the
// values defined by RFC 5280, section 5.3.1.
var ErrInvalidReasonCode = errors.New("invalid CRL reason code")

// CRLInformation carries the CRL-level fields that affect the encoded
// TBSCertList.
type CRLInformation struct {
	// ThisUpdate is the issue time of the CRL.
	ThisUpdate time.Time

	// NextUpdate is the time of the next CRL. The zero value omits the
	// optional nextUpdate field.
	NextUpdate time.Time

	// Number is the CRLNumber extension value. nil omits the extension.
	Number *big.Int
}

// CreateCRLInformation validates and normalizes the CRL-level fields.
func CreateCRLInformation(thisUpdate, nextUpdate time.Time, number *big.Int) (*CRLInformation, error) {
	if thisUpdate.IsZero() {
		thisUpdate = time.Now()
	}

	if !nextUpdate.IsZero() && !nextUpdate.After(thisUpdate) {
		return nil, fmt.Errorf("next update must be after this update")
	}

	if number != nil && number.Sign() < 0 {
		return nil, fmt.Errorf("CRL number must be non-negative")
	}

	return &CRLInformation{
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
		Number:     number,
	}, nil
}

// RevokedCertificate is one entry of the CRL revokedCertificates sequence.
type RevokedCertificate struct {
	SerialNumber    *big.Int
	RevocationDate  time.Time
	ReasonCode      *int
	ExtraExtensions []pkix.Extension
}

// CreateRevokedCertificate validates a single CRL entry.
func CreateRevokedCertificate(
	serial *big.Int,
	date time.Time,
	reason *int,
	extra []pkix.Extension,
) (RevokedCertificate, error) {
	if serial == nil {
		return RevokedCertificate{}, fmt.Errorf("serial number is required")
	}

	if date.IsZero() {
		return RevokedCertificate{}, fmt.Errorf("revocation date is required")
	}

	if reason != nil && !validReasonCode(*reason) {
		return RevokedCertificate{}, fmt.Errorf("%w: %d", ErrInvalidReasonCode, *reason)
	}

	return RevokedCertificate{
		SerialNumber:    serial,
		RevocationDate:  date,
		ReasonCode:      reason,
		ExtraExtensions: extra,
	}, nil
}

// validReasonCode reports whether code is one of the CRLReason values defined
// by RFC 5280, section 5.3.1. Value 7 is unused.
func validReasonCode(code int) bool {
	return code >= 0 && code <= 6 || code >= 8 && code <= 10
}
