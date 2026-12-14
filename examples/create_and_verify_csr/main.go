// Command create_and_verify_csr creates a PKCS#10 request with a
// challengePassword attribute and a requested KeyUsage extension, verifies its
// self-signature, and re-parses the DER output.
package main

import (
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"log"

	"github.com/breadrock1/gostx509"
	"github.com/breadrock1/gostx509/examples/internal/signer"
	"github.com/breadrock1/gostx509/gost"
	"github.com/breadrock1/gostx509/options"
)

var curveOID = gost.OIDParamTC26_256A

var (
	oidChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
	oidExtensionRequest  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidKeyUsage          = asn1.ObjectIdentifier{2, 5, 29, 15}
)

func main() {
	s, pub, err := signer.Generate(curveOID)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}

	// digitalSignature is bit 0 of the KeyUsage BIT STRING.
	keyUsage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	if err != nil {
		log.Fatalf("encode KeyUsage: %v", err)
	}

	challenge, err := asn1.Marshal("example-challenge")
	if err != nil {
		log.Fatalf("encode challengePassword: %v", err)
	}

	csr, err := gostx509.CreateCertificateRequest(&options.CreateCertificateRequestOptions{
		Subject: options.SubjectOptions{
			Information: options.SubjetInformationOptions{
				CommonName:   "Example Leaf",
				Country:      []string{"RU"},
				Organization: []string{"Example"},
			},
			PublicKeyOptions: options.SubjectPublicKeyOptions{
				CurveOID:     curveOID,
				Algorithm:    gost.AlgoR341012_256,
				RawPublicKey: pub,
			},
		},
		Signer: options.SignerOptions{
			RandReader:    rand.Reader,
			Signer:        s,
			SignAlgorithm: gost.AlgoR341012_256,
		},
		Attributes: []options.Attribute{
			{
				Type:   oidChallengePassword,
				Values: []asn1.RawValue{{FullBytes: challenge}},
			},
		},
		RequestedExtensions: []pkix.Extension{
			{
				Id:       oidKeyUsage,
				Critical: true,
				Value:    keyUsage,
			},
		},
	})
	if err != nil {
		log.Fatalf("create certificate request: %v", err)
	}

	if err := csr.Verify(); err != nil {
		log.Fatalf("verify certificate request: %v", err)
	}
	if csr.Subject.CommonName != "Example Leaf" {
		log.Fatalf("unexpected common name %q", csr.Subject.CommonName)
	}
	if csr.PublicKey.Algorithm != gost.AlgoR341012_256 {
		log.Fatalf("unexpected public key algorithm: %v", csr.PublicKey.Algorithm)
	}
	if !csr.PublicKey.CurveOID.Equal(curveOID) {
		log.Fatalf("unexpected curve OID: %s", csr.PublicKey.CurveOID)
	}
	if len(csr.PublicKey.RawPublicKey) != 64 {
		log.Fatalf("unexpected raw public key length: %d", len(csr.PublicKey.RawPublicKey))
	}
	if len(csr.Extensions) != 1 || !csr.Extensions[0].Id.Equal(oidKeyUsage) {
		log.Fatalf("expected a single KeyUsage extension, got %+v", csr.Extensions)
	}

	attributeOIDs := make([]asn1.ObjectIdentifier, 0, len(csr.Attributes))
	for _, attr := range csr.Attributes {
		attributeOIDs = append(attributeOIDs, attr.Type)
	}
	if !containsOID(attributeOIDs, oidChallengePassword) || !containsOID(attributeOIDs, oidExtensionRequest) {
		log.Fatalf("attributes %v must contain both challengePassword and extensionRequest", attributeOIDs)
	}

	reparsed, err := gostx509.ParseCertificateRequest(csr.Raw)
	if err != nil {
		log.Fatalf("re-parse certificate request: %v", err)
	}
	if err := reparsed.Verify(); err != nil {
		log.Fatalf("verify re-parsed certificate request: %v", err)
	}

	fmt.Printf("subject:              %s\n", csr.Subject)
	fmt.Printf("key algorithm:        %v\n", csr.PublicKey.Algorithm)
	fmt.Printf("signature algorithm:  %v\n", csr.SignatureAlgorithm)
	fmt.Printf("curve OID:            %s\n", csr.PublicKey.CurveOID)
	fmt.Printf("raw public key:       %d bytes\n", len(csr.PublicKey.RawPublicKey))
	fmt.Println("self-signature valid: true")
	fmt.Printf("attributes:           %v\n", attributeOIDs)

	for _, ext := range csr.Extensions {
		criticality := "non-critical"
		if ext.Critical {
			criticality = "critical"
		}

		fmt.Printf("extension:            %s (%s)\n", ext.Id, criticality)
	}
}

func containsOID(oids []asn1.ObjectIdentifier, want asn1.ObjectIdentifier) bool {
	for _, oid := range oids {
		if oid.Equal(want) {
			return true
		}
	}

	return false
}
