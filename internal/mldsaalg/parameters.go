// Package mldsaalg maps COSE signature identifiers to FIPS 204 parameter sets.
package mldsaalg

import (
	"crypto/fips140"
	"crypto/mldsa"

	"github.com/islishude/webauthn/protocol"
)

// Available reports whether this build of the Go standard library can verify ML-DSA.
func Available() bool {
	return fips140.Version() != "v1.0.0"
}

// Parameters returns the parameter set registered for alg in RFC 9964.
func Parameters(alg protocol.COSEAlgorithmIdentifier) (mldsa.Parameters, bool) {
	switch alg {
	case protocol.AlgorithmMLDSA44:
		return mldsa.MLDSA44(), true
	case protocol.AlgorithmMLDSA65:
		return mldsa.MLDSA65(), true
	case protocol.AlgorithmMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}
