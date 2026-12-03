package webauthn_test

import (
	"bytes"
	"crypto/fips140"
	"crypto/mldsa"
	"errors"
	"slices"
	"testing"

	"github.com/islishude/webauthn"
	"github.com/islishude/webauthn/browser"
	"github.com/islishude/webauthn/crypto/standard"
	"github.com/islishude/webauthn/internal/testceremony"
	"github.com/islishude/webauthn/protocol"
	storagejson "github.com/islishude/webauthn/storage/json"
)

func TestPasskeyMLDSALifecycle(t *testing.T) {
	c := rpConfig(t)
	rp, err := webauthn.New(c)
	if err != nil {
		t.Fatal(err)
	}
	user, err := protocol.NewUserHandle([]byte("account"))
	if err != nil {
		t.Fatal(err)
	}
	if fips140.Version() == "v1.0.0" {
		if !slices.Equal(c.PubKeyCredParams, protocol.RecommendedLevel3CredentialParameters()) {
			t.Fatal(c.PubKeyCredParams)
		}
		for _, algorithm := range []protocol.COSEAlgorithmIdentifier{-48, -49, -50} {
			if c.AlgorithmPolicy.AcceptsAlgorithm(algorithm) {
				t.Fatalf("preset enabled unavailable algorithm %d", algorithm)
			}
			if _, err := standard.NewVerifier(algorithm); !errors.Is(err, standard.ErrUnsupportedAlgorithm) {
				t.Fatalf("algorithm %d: %v", algorithm, err)
			}
		}
		return
	}
	for _, tc := range []struct {
		params mldsa.Parameters
		alg    protocol.COSEAlgorithmIdentifier
	}{
		{mldsa.MLDSA44(), -48}, {mldsa.MLDSA65(), -49}, {mldsa.MLDSA87(), -50},
	} {
		t.Run(tc.params.String(), func(t *testing.T) {
			ctx := t.Context()
			start, err := rp.StartRegistration(ctx, webauthn.RegistrationRequest{User: protocol.UserEntity{ID: user, Name: "account"}})
			if err != nil {
				t.Fatal(err)
			}
			options, err := browser.CredentialCreationOptionsFromProtocol(start.Options)
			if err != nil {
				t.Fatal(err)
			}
			var advertised []protocol.COSEAlgorithmIdentifier
			for _, p := range options.PubKeyCredParams {
				advertised = append(advertised, p.Algorithm)
				if !c.AlgorithmPolicy.AcceptsAlgorithm(p.Algorithm) {
					t.Fatalf("advertised disabled algorithm %d", p.Algorithm)
				}
			}
			if !slices.Equal(advertised, []protocol.COSEAlgorithmIdentifier{-8, -7, -257, -48, -49, -50}) {
				t.Fatal(advertised)
			}
			f := testceremony.NewMLDSA(t, start.State.RPID, user, tc.params, tc.alg)
			response, err := browser.RegistrationResponseFromJSON(f.RegistrationJSON(t, start.State))
			if err != nil {
				t.Fatal(err)
			}
			registered, err := rp.FinishRegistration(ctx, webauthn.RegistrationVerification{State: start.State, Response: response})
			if err != nil {
				t.Fatal(err)
			}
			data, err := storagejson.MarshalCredentialRecord(registered.Credential)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := storagejson.UnmarshalCredentialRecord(data, c.CredentialPublicKeyDecoder)
			if err != nil {
				t.Fatal(err)
			}
			if stored.PublicKey.Algorithm != tc.alg || !bytes.Equal(stored.PublicKey.Raw(), f.Record.PublicKey.Raw()) {
				t.Fatal("stored key differs from registered COSE key")
			}
			auth, err := rp.StartAuthentication(ctx, webauthn.AuthenticationRequest{})
			if err != nil {
				t.Fatal(err)
			}
			assertion, err := browser.AuthenticationResponseFromJSON(f.AuthenticationJSON(t, auth.State))
			if err != nil {
				t.Fatal(err)
			}
			result, err := rp.FinishAuthentication(ctx, webauthn.AuthenticationVerification{State: auth.State, Credential: stored, Response: assertion})
			if err != nil || !result.AuthenticatedAs.Equal(user) {
				t.Fatalf("login failed: %v", err)
			}
		})
	}
}
