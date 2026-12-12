package internal

import (
	"encoding/asn1"
	"fmt"
)

// MarshalSequence wraps an already DER-encoded body in a universal SEQUENCE.
func MarshalSequence(body []byte) ([]byte, error) {
	der, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      body,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal sequence: %w", err)
	}

	return der, nil
}

// ConcatBytes concatenates multiple byte slices into a single contiguous slice.
// It pre-allocates the full size to avoid reallocation.
func ConcatBytes(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// SwapEndianBytes ...
func SwapEndianBytes(data []byte) []byte {
	swapSlice := make([]byte, len(data))
	for i := range data {
		swapSlice[len(data)-1-i] = data[i]
	}

	return swapSlice
}
