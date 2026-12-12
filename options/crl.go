package options

import (
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"

	"github.com/breadrock1/gostx509/internal/models"
)

// CreateCRLOptions holds all parameters needed to issue a GOST X.509 v2 CRL.
type CreateCRLOptions struct {
	// Issuer describes the signing key and the CA certificate. Its
	// ParentCertificate is required: the CRL issuer name and AuthorityKeyIdentifier
	// are taken from it.
	Issuer IssuerOptions

	// ThisUpdate is the issue time of the CRL. The zero value means "now".
	ThisUpdate time.Time

	// NextUpdate is the time of the next CRL. The zero value omits the
	// optional nextUpdate field.
	NextUpdate time.Time

	// Number is the CRLNumber extension value. nil omits the extension.
	Number *big.Int

	// Revoked lists the certificate entries to include.
	Revoked []RevokedCertificate

	// ExtraExtensions are appended verbatim to the CRL extensions.
	ExtraExtensions []pkix.Extension
}

// RevokedCertificate describes one CRL entry before it is marshalled.
type RevokedCertificate struct {
	SerialNumber    *big.Int
	RevocationDate  time.Time
	ReasonCode      *int
	ExtraExtensions []pkix.Extension
}

// BuildIssuer validates the CRL issuer options and converts them into the
// internal model. Unlike certificate issuance, CRL issuance requires the CA
// certificate.
func (o *CreateCRLOptions) BuildIssuer() (*models.Issuer, error) {
	if o.Issuer.ParentCertificate == nil {
		return nil, fmt.Errorf("parent certificate is required for CRL issuance")
	}

	return o.Issuer.BuildIssuer()
}

// BuildCRLInformation validates the CRL-level fields.
func (o *CreateCRLOptions) BuildCRLInformation() (*models.CRLInformation, error) {
	return models.CreateCRLInformation(o.ThisUpdate, o.NextUpdate, o.Number)
}

// BuildRevokedCertificates validates and converts the CRL entries.
func (o *CreateCRLOptions) BuildRevokedCertificates() ([]models.RevokedCertificate, error) {
	entries := make([]models.RevokedCertificate, 0, len(o.Revoked))

	for index, entry := range o.Revoked {
		model, err := models.CreateRevokedCertificate(
			entry.SerialNumber,
			entry.RevocationDate,
			entry.ReasonCode,
			entry.ExtraExtensions,
		)
		if err != nil {
			return nil, fmt.Errorf("revoked certificate %d: %w", index, err)
		}

		entries = append(entries, model)
	}

	return entries, nil
}
