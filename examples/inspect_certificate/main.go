// Command inspect_certificate parses a DER certificate and prints its standard
// fields, every extension, and the GOST-specific values exposed by gost cert.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/breadrock1/gostx509"
)

func main() {
	in := flag.String("in", "test/resources/rfc9215/cert_tc26_256a.der", "path to a DER certificate")
	flag.Parse()

	der, err := os.ReadFile(*in)
	if err != nil {
		log.Fatalf("inspect certificate: %v", err)
	}

	cert, err := gostx509.ParseCertificate(der)
	if err != nil {
		log.Fatalf("inspect certificate: %v", err)
	}

	std := cert.StdCertificate()

	fmt.Printf("subject:              %s\n", std.Subject)
	fmt.Printf("issuer:               %s\n", std.Issuer)
	fmt.Printf("serial:               %s\n", std.SerialNumber)
	fmt.Printf("not before:           %s\n", std.NotBefore.Format(time.RFC3339))
	fmt.Printf("not after:            %s\n", std.NotAfter.Format(time.RFC3339))
	fmt.Printf("public key algorithm: %v\n", std.PublicKeyAlgorithm)
	fmt.Printf("isGOST:               %v\n", cert.IsGOST())
	fmt.Printf("key algorithm:        %v\n", cert.GOSTAlgorithm())
	fmt.Printf("signature algorithm:  %v\n", cert.SignatureAlgorithm())
	fmt.Printf("curve OID:            %s\n", cert.CurveOID())
	fmt.Printf("raw public key:       %d bytes\n", len(cert.PublicKeyRaw()))
	fmt.Printf("subject key id:       %s\n", hexOrDash(std.SubjectKeyId))
	fmt.Printf("authority key id:     %s\n", hexOrDash(std.AuthorityKeyId))

	fmt.Printf("extensions:           %d\n", len(std.Extensions))

	for _, ext := range std.Extensions {
		criticality := "non-critical"
		if ext.Critical {
			criticality = "critical"
		}

		fmt.Printf("  %s (%s), %d bytes\n", ext.Id, criticality, len(ext.Value))
	}
}

func hexOrDash(data []byte) string {
	if len(data) == 0 {
		return "-"
	}

	return hex.EncodeToString(data)
}
