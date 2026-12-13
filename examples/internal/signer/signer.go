// Package signer provides a software crypto.Signer for GOST keys.
//
// It exists only for the examples: private keys are generated in memory and are
// not persisted. Production code should keep the key outside the library, for
// example in a PKCS#11 token behind its own crypto.Signer.
package signer

import (
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/tarantool/go-gostcrypto"
)

// Signer is a crypto.Signer backed by a raw GOST private key on one curve.
type Signer struct {
	curve *gostcrypto.Curve
	key   []byte
	pub   []byte
}

// Generate creates an ephemeral GOST key pair on the curve identified by
// curveOID.
//
// It returns the signer and the raw public key in LE(X) || LE(Y) form.
func Generate(curveOID asn1.ObjectIdentifier) (*Signer, []byte, error) {
	curve, err := gostcrypto.CurveByOID(curveOID)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve curve: %w", err)
	}

	priv, pub, err := gostcrypto.GenerateEphemeralKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}

	return &Signer{curve: curve, key: priv, pub: pub}, pub, nil
}

// Public returns the raw GOST public key in LE(X) || LE(Y) form.
func (s *Signer) Public() crypto.PublicKey {
	return s.pub
}

// Sign signs digest with the GOST private key.
//
// The digest must already be hashed and converted to little-endian byte order;
// opts is ignored, as GOST signatures do not use crypto.SignerOpts.
func (s *Signer) Sign(rnd io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	sig, err := gostcrypto.SignDigestOnCurve(s.curve, s.key, digest, rnd)
	if err != nil {
		return nil, fmt.Errorf("sign digest: %w", err)
	}

	return sig, nil
}
