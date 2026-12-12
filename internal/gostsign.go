package internal

import (
	"crypto"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// SignGOST hashes data with the GOST digest matching algo, converts the digest
// to the little-endian representation GOST R 34.10 expects, and signs it with
// the provided crypto.Signer.
func SignGOST(
	rnd io.Reader,
	signer crypto.Signer,
	algo x509gost.GOSTAlgorithm,
	data []byte,
) ([]byte, error) {
	digest, err := HashForGOST(algo, data)
	if err != nil {
		return nil, fmt.Errorf("sign GOST: hash: %w", err)
	}

	// GOST R 34.10 reads the digest as a little-endian integer "alpha".
	digestLE := SwapEndianBytes(digest)

	sig, err := signer.Sign(rnd, digestLE, nil)
	if err != nil {
		return nil, fmt.Errorf("sign GOST: sign: %w", err)
	}

	return sig, nil
}

// VerifyGOST verifies a GOST signature over data using the raw public key
// (LE(X) || LE(Y)) on the curve identified by curveOID. The digest algorithm is
// derived from algo, which identifies the signature algorithm.
func VerifyGOST(
	curveOID asn1.ObjectIdentifier,
	pubRaw []byte,
	algo x509gost.GOSTAlgorithm,
	data, sig []byte,
) (bool, error) {
	curve, err := gostcrypto.CurveByOID(curveOID)
	if err != nil {
		return false, fmt.Errorf("verify GOST: resolve curve: %w", err)
	}

	digest, err := HashForGOST(algo, data)
	if err != nil {
		return false, fmt.Errorf("verify GOST: hash: %w", err)
	}

	digestLE := SwapEndianBytes(digest)

	return gostcrypto.VerifyDigestOnCurve(curve, pubRaw, digestLE, sig)
}
