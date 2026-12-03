// Package mldsaalg maps COSE signature identifiers to FIPS 204 parameter sets.
package mldsaalg

import (
	"crypto/mldsa"

	"github.com/islishude/webauthn/protocol"
)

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
