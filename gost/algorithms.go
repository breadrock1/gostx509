package gost

import "github.com/tarantool/go-gostcrypto/x509gost"

type GOSTAlgorithm int

const (
	// AlgoUnknown is the zero value used when no GOST algorithm is known
	// (e.g. for a non-GOST certificate).
	AlgoUnknown GOSTAlgorithm = iota
	// AlgoR341001 is GOST R 34.10-2001.
	AlgoR341001
	// AlgoR341012_256 is GOST R 34.10-2012 with 256-bit key.
	AlgoR341012_256
	// AlgoR341012_512 is GOST R 34.10-2012 with 512-bit key.
	AlgoR341012_512
)

// ToX509 maps the public GOSTAlgorithm onto the equivalent
// x509gost.GOSTAlgorithm. AlgoUnknown and any other unrecognized value map to
// the zero x509gost value, which is not a valid algorithm.
func (a GOSTAlgorithm) ToX509() x509gost.GOSTAlgorithm {
	switch a {
	case AlgoR341001:
		return x509gost.AlgoR341001
	case AlgoR341012_256:
		return x509gost.AlgoR341012_256
	case AlgoR341012_512:
		return x509gost.AlgoR341012_512
	case AlgoUnknown:
		return x509gost.GOSTAlgorithm(0)
	default:
		return x509gost.GOSTAlgorithm(0)
	}
}

// FromX509 maps an x509gost.GOSTAlgorithm onto the public GOSTAlgorithm.
// Values outside the three known GOST algorithms map to AlgoUnknown.
func FromX509(a x509gost.GOSTAlgorithm) GOSTAlgorithm {
	switch a {
	case x509gost.AlgoR341001:
		return AlgoR341001
	case x509gost.AlgoR341012_256:
		return AlgoR341012_256
	case x509gost.AlgoR341012_512:
		return AlgoR341012_512
	default:
		return AlgoUnknown
	}
}
