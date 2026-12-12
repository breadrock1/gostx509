package gost

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

func TestToX509(t *testing.T) {
	cases := []struct {
		name string
		in   GOSTAlgorithm
		want x509gost.GOSTAlgorithm
	}{
		{"r341001", AlgoR341001, x509gost.AlgoR341001},
		{"r341012_256", AlgoR341012_256, x509gost.AlgoR341012_256},
		{"r341012_512", AlgoR341012_512, x509gost.AlgoR341012_512},
		{"unknown", AlgoUnknown, x509gost.GOSTAlgorithm(0)},
		{"out of range", GOSTAlgorithm(99), x509gost.GOSTAlgorithm(0)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.in.ToX509())
		})
	}
}

func TestFromX509(t *testing.T) {
	cases := []struct {
		name string
		in   x509gost.GOSTAlgorithm
		want GOSTAlgorithm
	}{
		{"r341001", x509gost.AlgoR341001, AlgoR341001},
		{"r341012_256", x509gost.AlgoR341012_256, AlgoR341012_256},
		{"r341012_512", x509gost.AlgoR341012_512, AlgoR341012_512},
		{"zero", x509gost.GOSTAlgorithm(0), AlgoUnknown},
		{"unknown", x509gost.GOSTAlgorithm(99), AlgoUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, FromX509(tc.in))
		})
	}
}
