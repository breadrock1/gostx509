// Command create_certificate_chain issues a self-signed CA certificate and a
// leaf certificate signed by that CA, then checks the chain linkage: the leaf
// issuer must equal the CA subject and the leaf AuthorityKeyIdentifier must
// equal the CA SubjectKeyIdentifier.
package main

import (
	"bytes"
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

var (
	curveOID = gost.OIDParamTC26_256A
	algo     = gost.AlgoR341012_256
)

func main() {
	pathLen := 0

	caSigner, caPub, err := signer.Generate(curveOID)
	if err != nil {
		log.Fatalf("generate CA key: %v", err)
	}

	ca, err := gostcert.CreateCertificate(&options.CreateCertificateOptions{
		SerialNumber:      big.NewInt(1),
		TTL:               365 * 24 * time.Hour,
		IsCA:              true,
		PathLenConstraint: &pathLen,
		KeyUsage:          x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "Example Root CA",
				Country:      []string{"RU"},
				Organization: []string{"Example"},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    algo,
				RawPublicKey: caPub,
			},
		},
		Issuer: options.IssuerOptions{
			RandReader:    rand.Reader,
			Signer:        caSigner,
			SignAlgorithm: algo,
		},
	})
	if err != nil {
		log.Fatalf("issue CA certificate: %v", err)
	}

	_, leafPub, err := signer.Generate(curveOID)
	if err != nil {
		log.Fatalf("generate leaf key: %v", err)
	}

	leaf, err := gostcert.CreateCertificate(&options.CreateCertificateOptions{
		SerialNumber: big.NewInt(2),
		TTL:          90 * 24 * time.Hour,
		IsCA:         false,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "Example Leaf",
				Country:      []string{"RU"},
				Organization: []string{"Example"},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    algo,
				RawPublicKey: leafPub,
			},
		},
		Issuer: options.IssuerOptions{
			RandReader:        rand.Reader,
			Signer:            caSigner,
			SignAlgorithm:     algo,
			ParentCertificate: ca.StdCertificate(),
		},
	})
	if err != nil {
		log.Fatalf("issue leaf certificate: %v", err)
	}

	caStd := ca.StdCertificate()
	leafStd := leaf.StdCertificate()

	if got, want := leafStd.Issuer.String(), caStd.Subject.String(); got != want {
		log.Fatalf("leaf issuer %q does not match CA subject %q", got, want)
	}
	if !bytes.Equal(leafStd.AuthorityKeyId, caStd.SubjectKeyId) {
		log.Fatalf("leaf AuthorityKeyId %x does not match CA SubjectKeyId %x", leafStd.AuthorityKeyId, caStd.SubjectKeyId)
	}
	if !ca.IsGOST() || !leaf.IsGOST() {
		log.Fatalf("both certificates must be GOST certificates")
	}
	if leaf.GOSTAlgorithm() != algo || leaf.SignatureAlgorithm() != algo {
		log.Fatalf("unexpected leaf algorithms: key=%v signature=%v", leaf.GOSTAlgorithm(), leaf.SignatureAlgorithm())
	}

	fmt.Println("CA certificate")
	printCertificate(ca)
	fmt.Println()
	fmt.Println("Leaf certificate")
	printCertificate(leaf)
	fmt.Println()
	fmt.Println("AuthorityKeyId matches CA SubjectKeyId: true")
}

func printCertificate(cert *gostcert.Certificate) {
	std := cert.StdCertificate()

	fmt.Printf("  subject:             %s\n", std.Subject)
	fmt.Printf("  issuer:              %s\n", std.Issuer)
	fmt.Printf("  serial:              %s\n", std.SerialNumber)
	fmt.Printf("  not before:          %s\n", std.NotBefore.Format(time.RFC3339))
	fmt.Printf("  not after:           %s\n", std.NotAfter.Format(time.RFC3339))
	fmt.Printf("  isGOST:              %v\n", cert.IsGOST())
	fmt.Printf("  key algorithm:       %v\n", cert.GOSTAlgorithm())
	fmt.Printf("  signature algorithm: %v\n", cert.SignatureAlgorithm())
	fmt.Printf("  curve OID:           %s\n", cert.CurveOID())
	fmt.Printf("  raw public key:      %d bytes\n", len(cert.PublicKeyRaw()))
}
