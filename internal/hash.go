package internal

import (
	"fmt"

	"github.com/tarantool/go-gostcrypto/x509gost"
)

type Hasher interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
}

// HashForGOST hashes data with the GOST hash algorithm corresponding to the
// given GOST algorithm and returns the digest in canonical big-endian order.
//
// GOST R 34.10 reads the digest as a little-endian integer ("alpha"), so
// callers that sign or verify must reverse the result; SignGOST and VerifyGOST
// do this. The big-endian output is suitable for key identifiers (SKI/AKI).
func HashForGOST(algo x509gost.GOSTAlgorithm, data []byte) ([]byte, error) {
	hasher, err := GostAlgorithmToHash(algo)
	if err != nil {
		return nil, fmt.Errorf("hashForGOST: failed to get hasher %w", err)
	}

	_, err = hasher.Write(data)
	if err != nil {
		return nil, fmt.Errorf("hashForGOST: failed to write hash data %w", err)
	}
	digest := hasher.Sum(nil)

	return digest, nil
}
