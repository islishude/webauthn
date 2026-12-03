package packed_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	fxcbor "github.com/fxamacker/cbor/v2"

	"github.com/islishude/webauthn/attestation"
	"github.com/islishude/webauthn/attestation/packed"
	"github.com/islishude/webauthn/codec"
	codeccbor "github.com/islishude/webauthn/codec/cbor"
	webcrypto "github.com/islishude/webauthn/crypto"
	"github.com/islishude/webauthn/crypto/standard"
	"github.com/islishude/webauthn/protocol"
)

type testRootPool struct {
	roots *x509.CertPool
	now   time.Time
}

func (p testRootPool) VerifyCertificateChain(_ context.Context, chain webcrypto.CertificateChain, _ webcrypto.CertificateVerificationContext) (webcrypto.CertificateVerification, error) {
	leaf, err := x509.ParseCertificate(chain[0].Raw())
	if err != nil {
		return webcrypto.CertificateVerification{}, err
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: p.roots, CurrentTime: p.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
			return webcrypto.CertificateVerification{}, err
		}
		return webcrypto.CertificateVerification{}, nil
	}
	return webcrypto.CertificateVerification{Trusted: true}, nil
}

func TestMLDSAPackedAttestation(t *testing.T) {
	if fips140.Version() == "v1.0.0" {
		t.Skip("frozen Go cryptographic module v1.0.0 lacks ML-DSA")
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	mode, err := fxcbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg    protocol.COSEAlgorithmIdentifier
		params mldsa.Parameters
	}{
		{-48, mldsa.MLDSA44()}, {-49, mldsa.MLDSA65()}, {-50, mldsa.MLDSA87()},
	} {
		t.Run(tc.params.String(), func(t *testing.T) {
			signer, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := standard.NewVerifier(tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			v := packed.New(verifier)
			fixture := newPackedFixture(t)
			for _, kind := range []string{"self", "x5c"} {
				t.Run(kind, func(t *testing.T) {
					fields := map[int]any{1: 7, 3: tc.alg, -1: signer.PublicKey().Bytes()}
					stmt := codec.AttestationStatement{"alg": int64(tc.alg)}
					if kind == "x5c" {
						// A classical credential attested by an ML-DSA leaf under an ECDSA issuer.
						credential, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
						if err != nil {
							t.Fatal(err)
						}
						point, err := credential.PublicKey.Bytes()
						if err != nil {
							t.Fatal(err)
						}
						fields = map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]}
						leaf := &x509.Certificate{SerialNumber: big.NewInt(2), RawSubject: packedSubjectDER(t, false, false), NotBefore: root.NotBefore, NotAfter: root.NotAfter, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
						der, err := x509.CreateCertificate(rand.Reader, leaf, root, signer.PublicKey(), rootKey)
						if err != nil {
							t.Fatal(err)
						}
						stmt["x5c"] = [][]byte{der}
					}
					raw, err := mode.Marshal(fields)
					if err != nil {
						t.Fatal(err)
					}
					credential, err := codeccbor.MustNewDecoder().DecodeCredentialPublicKey(raw)
					if err != nil {
						t.Fatal(err)
					}
					prefix := fixture.authenticatorData.Bytes()
					data, err := protocol.NewAuthenticatorData(append(prefix[:len(prefix)-1], raw...))
					if err != nil {
						t.Fatal(err)
					}
					sig, err := signer.Sign(rand.Reader, append(data.Bytes(), fixture.clientDataHash...), nil)
					if err != nil {
						t.Fatal(err)
					}
					stmt["sig"] = sig
					request := attestation.VerificationRequest{Format: "packed", AuthenticatorData: data, ClientDataHash: fixture.clientDataHash, Statement: stmt, CredentialPublicKey: credential}
					result, err := v.VerifyAttestation(t.Context(), request)
					if err != nil || !result.CryptographicallyValid {
						t.Fatalf("verification: %v", err)
					}
					if kind == "self" && result.Type != attestation.TypeSelf {
						t.Fatal(result.Type)
					}
					if kind == "x5c" {
						for _, policyCase := range []struct {
							pool    *x509.CertPool
							trusted bool
						}{{roots, true}, {x509.NewCertPool(), false}} {
							policy := attestation.RequireTrustedRoots(testRootPool{policyCase.pool, now}, webcrypto.CertificateVerificationContext{})
							trust, err := policy.EvaluateAttestationTrust(t.Context(), attestation.TrustRequest{Format: "packed", Result: result})
							if err != nil || trust.Accepted != policyCase.trusted {
								t.Fatalf("root policy: %v %v", trust, err)
							}
						}
					}
					stmt["alg"] = int64(-49)
					if tc.alg == -49 {
						stmt["alg"] = int64(-50)
					}
					if _, err = v.VerifyAttestation(t.Context(), request); !errors.Is(err, packed.ErrAlgorithmMismatch) {
						t.Fatalf("mismatched parameters: %v", err)
					}
					if kind == "x5c" {
						stmt["alg"] = int64(protocol.AlgorithmES256)
						if _, err := v.VerifyAttestation(t.Context(), request); !errors.Is(err, packed.ErrAlgorithmMismatch) {
							t.Fatalf("ML-DSA leaf with classical statement: %v", err)
						}
						classical := newAttestationCertificate(t, certificateOptions{aaguid: fixture.aaguid})
						stmt["alg"] = int64(tc.alg)
						stmt["x5c"] = [][]byte{classical.raw}
						if _, err := v.VerifyAttestation(t.Context(), request); !errors.Is(err, packed.ErrAlgorithmMismatch) {
							t.Fatalf("classical leaf with ML-DSA statement: %v", err)
						}
					}
				})
			}
		})
	}
}
