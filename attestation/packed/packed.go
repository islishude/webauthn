// Package packed verifies WebAuthn "packed" attestation statements.
package packed

import (
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/islishude/webauthn/attestation"
	"github.com/islishude/webauthn/attestation/internal/attcrypto"
	"github.com/islishude/webauthn/attestation/internal/x509util"
	"github.com/islishude/webauthn/codec"
	webcrypto "github.com/islishude/webauthn/crypto"
	"github.com/islishude/webauthn/internal/interfaceutil"
	"github.com/islishude/webauthn/internal/mldsaalg"
	"github.com/islishude/webauthn/protocol"
)

const format = "packed"

var (
	// ErrInvalidStatement reports a malformed packed attestation statement.
	ErrInvalidStatement = errors.New("invalid packed attestation statement")
	// ErrAlgorithmMismatch reports a statement algorithm incompatible with its signing key.
	ErrAlgorithmMismatch = errors.New("packed attestation algorithm mismatch")
	// ErrInvalidSignature reports a packed attestation signature failure.
	ErrInvalidSignature = errors.New("invalid packed attestation signature")
	// ErrCertificateRequirements reports a packed x5c certificate requirement failure.
	ErrCertificateRequirements = errors.New("packed attestation certificate requirements failed")
)

// Verifier verifies the exact "packed" attestation format.
type Verifier struct {
	signatureVerifier webcrypto.SignatureVerifier
}

// New returns a packed attestation verifier using signatureVerifier for all
// attestation signature checks.
func New(signatureVerifier webcrypto.SignatureVerifier) Verifier {
	return Verifier{signatureVerifier: signatureVerifier}
}

// Format returns the WebAuthn attestation format identifier.
func (Verifier) Format() string {
	return format
}

// VerifyAttestation verifies packed self-attestation and x5c attestation
// statements.
func (v Verifier) VerifyAttestation(ctx context.Context, request attestation.VerificationRequest) (attestation.VerificationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if request.Format != format || interfaceutil.IsNil(v.signatureVerifier) {
		return attestation.VerificationResult{}, ErrInvalidStatement
	}

	statement, err := parseStatement(request.Statement)
	if err != nil {
		return attestation.VerificationResult{}, err
	}

	if request.AuthenticatorData.Len() == 0 || len(request.ClientDataHash) == 0 {
		return attestation.VerificationResult{}, ErrInvalidStatement
	}
	signed := attcrypto.SignedData(request.AuthenticatorData, request.ClientDataHash)

	if statement.hasX5C {
		return v.verifyX5C(ctx, request, statement, signed)
	}

	return v.verifySelf(ctx, request, statement, signed)
}

func (v Verifier) verifySelf(ctx context.Context, request attestation.VerificationRequest, statement packedStatement, signed []byte) (attestation.VerificationResult, error) {
	if statement.algorithm != request.CredentialPublicKey.Algorithm {
		return attestation.VerificationResult{}, ErrAlgorithmMismatch
	}
	if err := v.verifySignature(ctx, statement.algorithm, request.CredentialPublicKey.PublicKeyMaterial(), request.CredentialPublicKey.Raw(), signed, statement.signature); err != nil {
		return attestation.VerificationResult{}, err
	}

	return attestation.VerificationResult{
		Type:                   attestation.TypeSelf,
		TrustPath:              attestation.TrustPath{Kind: attestation.TrustPathNone},
		CryptographicallyValid: true,
	}, nil
}

func (v Verifier) verifyX5C(ctx context.Context, request attestation.VerificationRequest, statement packedStatement, signed []byte) (attestation.VerificationResult, error) {
	parsedAuthData, err := protocol.ParseAuthenticatorData(request.AuthenticatorData)
	if err != nil {
		return attestation.VerificationResult{}, fmt.Errorf("%w: %w", ErrInvalidStatement, err)
	}
	if parsedAuthData.AttestedCredentialData == nil {
		return attestation.VerificationResult{}, ErrInvalidStatement
	}

	chain, certificates, err := x509util.ParseCertificateChain(statement.x5c, ErrInvalidStatement)
	if err != nil {
		return attestation.VerificationResult{}, err
	}
	leaf := certificates[0]
	if err := validatePackedCertificate(leaf, parsedAuthData.AttestedCredentialData.AAGUID, request.ConveyancePreference); err != nil {
		return attestation.VerificationResult{}, err
	}
	leafMaterial, err := packedPublicKey(leaf.PublicKey, statement.algorithm)
	if err != nil {
		return attestation.VerificationResult{}, err
	}
	if err := v.verifySignature(ctx, statement.algorithm, leafMaterial, nil, signed, statement.signature); err != nil {
		return attestation.VerificationResult{}, err
	}

	return attestation.VerificationResult{
		Type:                   attestation.TypeUncertain,
		TrustPath:              attestation.TrustPath{Kind: attestation.TrustPathX509, Certificates: chain},
		CryptographicallyValid: true,
	}, nil
}

func packedPublicKey(publicKey any, algorithm protocol.COSEAlgorithmIdentifier) (codec.CredentialPublicKeyMaterial, error) {
	key, isMLDSAKey := publicKey.(*mldsa.PublicKey)
	params, isMLDSAAlgorithm := mldsaalg.Parameters(algorithm)
	if isMLDSAKey || isMLDSAAlgorithm {
		if key == nil || !isMLDSAAlgorithm || key.Parameters() != params {
			return codec.CredentialPublicKeyMaterial{}, ErrAlgorithmMismatch
		}
		return codec.CredentialPublicKeyMaterial{AKP: &codec.AKPPublicKeyMaterial{Algorithm: algorithm, PublicKey: key.Bytes()}}, nil
	}
	material, ok := x509util.PublicKeyMaterial(publicKey)
	if !ok {
		return codec.CredentialPublicKeyMaterial{}, ErrCertificateRequirements
	}
	return material, nil
}

func (v Verifier) verifySignature(ctx context.Context, algorithm protocol.COSEAlgorithmIdentifier, publicKey codec.CredentialPublicKeyMaterial, rawCredentialPublicKey []byte, signed []byte, signature []byte) error {
	return attcrypto.VerifySignature(ctx, v.signatureVerifier, algorithm, publicKey, rawCredentialPublicKey, signed, signature, ErrInvalidStatement, ErrInvalidSignature)
}

var _ attestation.Verifier = Verifier{}
