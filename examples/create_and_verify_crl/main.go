// Command create_and_verify_crl issues a CA certificate, creates a CRL with two
// revoked entries, verifies the CRL signature against the CA, looks serial
// numbers up, and re-parses the DER output.
package main

import (
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"log"
	"math/big"
	"time"

	"github.com/breadrock1/gostx509"
	"github.com/breadrock1/gostx509/examples/internal/signer"
	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/options"
)

var curveOID = gost.OIDParamTC26_256A

// Revocation reason codes (RFC 5280, section 5.3.1).
const (
	reasonKeyCompromise = 1
	reasonSuperseded    = 4
)

func main() {
	caSigner, caPub, err := signer.Generate(curveOID)
	if err != nil {
		log.Fatalf("generate CA key: %v", err)
	}

	ca, err := gostx509.CreateCertificate(&options.CreateCertificateOptions{
		SerialNumber: big.NewInt(1),
		TTL:          365 * 24 * time.Hour,
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "Example CRL CA",
				Country:      []string{"RU"},
				Organization: []string{"Example"},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    gost.AlgoR341012_256,
				RawPublicKey: caPub,
			},
		},
		Issuer: options.IssuerOptions{
			RandReader:    rand.Reader,
			Signer:        caSigner,
			SignAlgorithm: gost.AlgoR341012_256,
		},
	})
	if err != nil {
		log.Fatalf("issue CA certificate: %v", err)
	}

	now := time.Now()
	keyCompromise := reasonKeyCompromise
	superseded := reasonSuperseded

	crl, err := gostx509.CreateCRL(&options.CreateCRLOptions{
		Issuer: options.IssuerOptions{
			RandReader:        rand.Reader,
			Signer:            caSigner,
			SignAlgorithm:     gost.AlgoR341012_256,
			ParentCertificate: ca.StdCertificate(),
		},
		ThisUpdate: now,
		NextUpdate: now.Add(24 * time.Hour),
		Number:     big.NewInt(1),
		Revoked: []options.RevokedCertificate{
			{
				SerialNumber:   big.NewInt(10),
				RevocationDate: now.Add(-time.Hour),
				ReasonCode:     &keyCompromise,
			},
			{
				SerialNumber:   big.NewInt(20),
				RevocationDate: now,
				ReasonCode:     &superseded,
			},
		},
	})
	if err != nil {
		log.Fatalf("create CRL: %v", err)
	}

	if err := crl.Verify(ca); err != nil {
		log.Fatalf("verify CRL: %v", err)
	}

	entry, revoked := crl.IsRevoked(big.NewInt(10))
	if !revoked || entry.ReasonCode == nil || *entry.ReasonCode != reasonKeyCompromise {
		log.Fatalf("serial 10 must be revoked with reason %d, got %+v", reasonKeyCompromise, entry)
	}

	if _, revoked := crl.IsRevoked(big.NewInt(99)); revoked {
		log.Fatalf("serial 99 must not be present in the CRL")
	}

	reparsed, err := gostx509.ParseCRL(crl.Raw)
	if err != nil {
		log.Fatalf("re-parse CRL: %v", err)
	}
	if reparsed.Number == nil || reparsed.Number.Cmp(crl.Number) != 0 {
		log.Fatalf("re-parsed CRL number %v does not match %v", reparsed.Number, crl.Number)
	}
	if len(reparsed.RevokedCertificates) != 2 {
		log.Fatalf("re-parsed CRL has %d entries, want 2", len(reparsed.RevokedCertificates))
	}
	if err := reparsed.Verify(ca); err != nil {
		log.Fatalf("verify re-parsed CRL: %v", err)
	}

	fmt.Printf("CRL issuer:  %s\n", crl.Issuer)
	fmt.Printf("CRL number:  %v\n", crl.Number)
	fmt.Printf("this update: %s\n", crl.ThisUpdate.Format(time.RFC3339))
	fmt.Printf("next update: %s\n", crl.NextUpdate.Format(time.RFC3339))
	fmt.Println("CRL verified by CA: true")
	fmt.Println("revoked entries:")

	for _, entry := range crl.RevokedCertificates {
		reason := "unspecified"
		if entry.ReasonCode != nil {
			reason = fmt.Sprintf("%d", *entry.ReasonCode)
		}

		fmt.Printf("  serial %s at %s, reason %s\n",
			entry.SerialNumber,
			entry.RevocationDate.Format(time.RFC3339),
			reason,
		)
	}

	fmt.Println("IsRevoked(99): false")
	fmt.Printf("re-parsed entries: %d\n", len(reparsed.RevokedCertificates))
}
