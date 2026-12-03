package protocol

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/islishude/webauthn/internal/protocolidentifier"
)

// ErrUnsupportedValue marks a DOMString value that is not accepted at a
// validation boundary.
var ErrUnsupportedValue = errors.New("unsupported protocol value")

// ValueError reports an unsupported protocol value.
type ValueError struct {
	Field string
	Value string
}

func (e ValueError) Error() string {
	return fmt.Sprintf("%s has unsupported value %q", e.Field, e.Value)
}

func (e ValueError) Unwrap() error {
	return ErrUnsupportedValue
}

// PublicKeyCredentialType is the WebAuthn credential type DOMString.
type PublicKeyCredentialType string

const (
	// CredentialTypePublicKey is the only credential type accepted by WebAuthn.
	CredentialTypePublicKey PublicKeyCredentialType = "public-key"
)

// Known reports whether the value is known by this package.
func (t PublicKeyCredentialType) Known() bool {
	return t == CredentialTypePublicKey
}

// Validate rejects unknown credential types at protocol validation boundaries.
func (t PublicKeyCredentialType) Validate() error {
	if !t.Known() {
		return ValueError{Field: "credential type", Value: string(t)}
	}

	return nil
}

// AuthenticatorTransport is a credential transport hint.
type AuthenticatorTransport string

const (
	TransportUSB       AuthenticatorTransport = "usb"
	TransportNFC       AuthenticatorTransport = "nfc"
	TransportBLE       AuthenticatorTransport = "ble"
	TransportSmartCard AuthenticatorTransport = "smart-card"
	TransportHybrid    AuthenticatorTransport = "hybrid"
	TransportInternal  AuthenticatorTransport = "internal"
)

// Known reports whether the value is known by this package.
func (t AuthenticatorTransport) Known() bool {
	switch t {
	case TransportUSB, TransportNFC, TransportBLE, TransportSmartCard, TransportHybrid, TransportInternal:
		return true
	default:
		return false
	}
}

// PublicKeyCredentialHint guides the user agent's ceremony UI.
type PublicKeyCredentialHint string

const (
	HintSecurityKey  PublicKeyCredentialHint = "security-key"
	HintClientDevice PublicKeyCredentialHint = "client-device"
	HintHybrid       PublicKeyCredentialHint = "hybrid"
)

// Known reports whether the value is known by this package.
func (h PublicKeyCredentialHint) Known() bool {
	switch h {
	case HintSecurityKey, HintClientDevice, HintHybrid:
		return true
	default:
		return false
	}
}

// AttestationConveyancePreference is the RP's requested attestation conveyance.
type AttestationConveyancePreference string

const (
	AttestationNone       AttestationConveyancePreference = "none"
	AttestationIndirect   AttestationConveyancePreference = "indirect"
	AttestationDirect     AttestationConveyancePreference = "direct"
	AttestationEnterprise AttestationConveyancePreference = "enterprise"
)

// Known reports whether the value is known by this package.
func (p AttestationConveyancePreference) Known() bool {
	switch p {
	case AttestationNone, AttestationIndirect, AttestationDirect, AttestationEnterprise:
		return true
	default:
		return false
	}
}

// UserVerificationRequirement is the RP's user verification preference.
type UserVerificationRequirement string

const (
	UserVerificationRequired    UserVerificationRequirement = "required"
	UserVerificationPreferred   UserVerificationRequirement = "preferred"
	UserVerificationDiscouraged UserVerificationRequirement = "discouraged"
)

// Known reports whether the value is known by this package.
func (r UserVerificationRequirement) Known() bool {
	switch r {
	case UserVerificationRequired, UserVerificationPreferred, UserVerificationDiscouraged:
		return true
	default:
		return false
	}
}

// AuthenticatorAttachment is the RP's authenticator attachment preference.
type AuthenticatorAttachment string

const (
	AuthenticatorAttachmentPlatform      AuthenticatorAttachment = "platform"
	AuthenticatorAttachmentCrossPlatform AuthenticatorAttachment = "cross-platform"
)

// Known reports whether the value is known by this package.
func (a AuthenticatorAttachment) Known() bool {
	switch a {
	case AuthenticatorAttachmentPlatform, AuthenticatorAttachmentCrossPlatform:
		return true
	default:
		return false
	}
}

// ResidentKeyRequirement is the discoverable credential preference.
type ResidentKeyRequirement string

const (
	ResidentKeyDiscouraged ResidentKeyRequirement = "discouraged"
	ResidentKeyPreferred   ResidentKeyRequirement = "preferred"
	ResidentKeyRequired    ResidentKeyRequirement = "required"
)

// Known reports whether the value is known by this package.
func (r ResidentKeyRequirement) Known() bool {
	switch r {
	case ResidentKeyDiscouraged, ResidentKeyPreferred, ResidentKeyRequired:
		return true
	default:
		return false
	}
}

// COSEAlgorithmIdentifier identifies a COSE signing algorithm.
type COSEAlgorithmIdentifier int64

const (
	AlgorithmEdDSA  COSEAlgorithmIdentifier = -8
	AlgorithmES256  COSEAlgorithmIdentifier = -7
	AlgorithmESP256 COSEAlgorithmIdentifier = -9
	AlgorithmES384  COSEAlgorithmIdentifier = -35
	AlgorithmESP384 COSEAlgorithmIdentifier = -51
	AlgorithmES512  COSEAlgorithmIdentifier = -36
	AlgorithmESP512 COSEAlgorithmIdentifier = -52
	// AlgorithmMLDSA44 identifies the RFC 9964 ML-DSA-44 signature algorithm.
	AlgorithmMLDSA44 COSEAlgorithmIdentifier = -48
	// AlgorithmMLDSA65 identifies the RFC 9964 ML-DSA-65 signature algorithm.
	AlgorithmMLDSA65 COSEAlgorithmIdentifier = -49
	// AlgorithmMLDSA87 identifies the RFC 9964 ML-DSA-87 signature algorithm.
	AlgorithmMLDSA87 COSEAlgorithmIdentifier = -50
	AlgorithmEd448   COSEAlgorithmIdentifier = -53
	AlgorithmRS256   COSEAlgorithmIdentifier = -257
	AlgorithmRS384   COSEAlgorithmIdentifier = -258
	AlgorithmRS512   COSEAlgorithmIdentifier = -259
	AlgorithmPS256   COSEAlgorithmIdentifier = -37
	AlgorithmPS384   COSEAlgorithmIdentifier = -38
	AlgorithmPS512   COSEAlgorithmIdentifier = -39
	AlgorithmEd25519 COSEAlgorithmIdentifier = -19
)

const (
	minCOSEAlgorithmIdentifier = COSEAlgorithmIdentifier(-1 << 31)
	maxCOSEAlgorithmIdentifier = COSEAlgorithmIdentifier(1<<31 - 1)
)

// Validate rejects values outside the Web IDL long range used by WebAuthn.
func (a COSEAlgorithmIdentifier) Validate() error {
	if a < minCOSEAlgorithmIdentifier || a > maxCOSEAlgorithmIdentifier {
		return ValueError{Field: "COSE algorithm", Value: strconv.FormatInt(int64(a), 10)}
	}
	return nil
}

// RecommendedLevel3CredentialParameters returns the WebAuthn Level 3 baseline
// public-key credential algorithm preference order.
// This explicit preference includes EdDSA; omitted ceremony parameters instead
// use ES256/RS256. Configure the verifier to accept every advertised algorithm.
func RecommendedLevel3CredentialParameters() []CredentialParameter {
	return []CredentialParameter{
		{Type: CredentialTypePublicKey, Algorithm: AlgorithmEdDSA},
		{Type: CredentialTypePublicKey, Algorithm: AlgorithmES256},
		{Type: CredentialTypePublicKey, Algorithm: AlgorithmRS256},
	}
}

// CredentialParameter describes an accepted public-key algorithm.
type CredentialParameter struct {
	Type      PublicKeyCredentialType
	Algorithm COSEAlgorithmIdentifier
}

// Validate checks the extension-point credential type is non-empty and the
// algorithm fits Web IDL long. Ceremony builders ignore unsupported types.
func (p CredentialParameter) Validate() error {
	if p.Type == "" {
		return ValueError{Field: "credential type", Value: ""}
	}
	return p.Algorithm.Validate()
}

// RPEntity is the relying-party entity dictionary.
type RPEntity struct {
	ID   string
	Name string
}

// Validate checks fields required by the RP entity dictionary.
func (e RPEntity) Validate() error {
	if e.ID == "" {
		return errors.New("rp id is required")
	}
	if e.Name == "" {
		return errors.New("rp name is required")
	}

	return nil
}

// UserEntity is the public-key credential user entity dictionary.
type UserEntity struct {
	ID          UserHandle
	Name        string
	DisplayName string
}

// Validate checks fields required by the user entity dictionary.
func (e UserEntity) Validate() error {
	if e.ID.Len() == 0 {
		return errors.New("user id is required")
	}
	if e.Name == "" {
		return errors.New("user name is required")
	}
	return nil
}

// CredentialDescriptor identifies a credential and optional transport hints.
type CredentialDescriptor struct {
	Type       PublicKeyCredentialType
	ID         CredentialID
	Transports []AuthenticatorTransport
}

// Validate checks fields required by the credential descriptor dictionary.
func (d CredentialDescriptor) Validate() error {
	if err := d.Type.Validate(); err != nil {
		return err
	}
	if d.ID.Len() == 0 {
		return errors.New("credential id is required")
	}

	return nil
}

// Clone returns a defensive copy of the descriptor.
func (d CredentialDescriptor) Clone() CredentialDescriptor {
	return CredentialDescriptor{
		Type:       d.Type,
		ID:         CredentialID{byteValue: byteValue{value: d.ID.bytes()}},
		Transports: slices.Clone(d.Transports),
	}
}

// AuthenticatorSelectionCriteria describes authenticator selection preferences.
type AuthenticatorSelectionCriteria struct {
	AuthenticatorAttachment AuthenticatorAttachment
	ResidentKey             ResidentKeyRequirement
	RequireResidentKey      bool
	UserVerification        UserVerificationRequirement
}

// Validate checks explicitly configured selection values; nil and empty fields
// retain the browser and ceremony defaults.
func (c *AuthenticatorSelectionCriteria) Validate() error {
	if c == nil {
		return nil
	}
	for _, field := range []struct {
		name, value string
		known       bool
	}{
		{"authenticatorAttachment", string(c.AuthenticatorAttachment), c.AuthenticatorAttachment.Known()},
		{"residentKey", string(c.ResidentKey), c.ResidentKey.Known()},
		{"userVerification", string(c.UserVerification), c.UserVerification.Known()},
	} {
		if field.value != "" && !field.known {
			return ValueError{Field: field.name, Value: field.value}
		}
	}
	return nil
}

// Clone returns a defensive copy of the criteria.
func (c *AuthenticatorSelectionCriteria) Clone() *AuthenticatorSelectionCriteria {
	if c == nil {
		return nil
	}

	return &AuthenticatorSelectionCriteria{
		AuthenticatorAttachment: c.AuthenticatorAttachment,
		ResidentKey:             c.ResidentKey,
		RequireResidentKey:      c.RequireResidentKey,
		UserVerification:        c.UserVerification,
	}
}

// ExtensionInputs preserves client extension inputs by identifier.
type ExtensionInputs map[string]ExtensionInput

// ClientCapability identifies a client capability reported by WebAuthn Level 3.
type ClientCapability string

const (
	ClientCapabilityConditionalCreate                  ClientCapability = "conditionalCreate"
	ClientCapabilityConditionalGet                     ClientCapability = "conditionalGet"
	ClientCapabilityHybridTransport                    ClientCapability = "hybridTransport"
	ClientCapabilityPasskeyPlatformAuthenticator       ClientCapability = "passkeyPlatformAuthenticator"
	ClientCapabilityUserVerifyingPlatformAuthenticator ClientCapability = "userVerifyingPlatformAuthenticator"
	ClientCapabilityRelatedOrigins                     ClientCapability = "relatedOrigins"
	ClientCapabilitySignalAllAcceptedCredentials       ClientCapability = "signalAllAcceptedCredentials"
	ClientCapabilitySignalCurrentUserDetails           ClientCapability = "signalCurrentUserDetails"
	ClientCapabilitySignalUnknownCredential            ClientCapability = "signalUnknownCredential"
)

// Known reports whether the value is known by this package.
func (c ClientCapability) Known() bool {
	switch c {
	case ClientCapabilityConditionalCreate,
		ClientCapabilityConditionalGet,
		ClientCapabilityHybridTransport,
		ClientCapabilityPasskeyPlatformAuthenticator,
		ClientCapabilityUserVerifyingPlatformAuthenticator,
		ClientCapabilityRelatedOrigins,
		ClientCapabilitySignalAllAcceptedCredentials,
		ClientCapabilitySignalCurrentUserDetails,
		ClientCapabilitySignalUnknownCredential:
		return true
	default:
		return false
	}
}

// PublicKeyCredentialCreationOptions is the core creation options model before
// any browser JSON transport encoding.
type PublicKeyCredentialCreationOptions struct {
	RP                     RPEntity
	User                   UserEntity
	Challenge              Challenge
	PubKeyCredParams       []CredentialParameter
	TimeoutMilliseconds    uint32
	ExcludeCredentials     []CredentialDescriptor
	AuthenticatorSelection *AuthenticatorSelectionCriteria
	Hints                  []PublicKeyCredentialHint
	Attestation            AttestationConveyancePreference
	AttestationFormats     []string
	Extensions             ExtensionInputs
}

// Validate checks the required WebAuthn creation option fields.
func (o PublicKeyCredentialCreationOptions) Validate() error {
	if err := o.AuthenticatorSelection.Validate(); err != nil {
		return err
	}
	if err := o.RP.Validate(); err != nil {
		return err
	}
	if err := o.User.Validate(); err != nil {
		return err
	}
	if o.Challenge.Len() == 0 {
		return errors.New("challenge is required")
	}
	hasSupportedCredentialType := len(o.PubKeyCredParams) == 0
	for _, param := range o.PubKeyCredParams {
		if err := param.Validate(); err != nil {
			return err
		}
		if param.Type == CredentialTypePublicKey {
			hasSupportedCredentialType = true
		}
	}
	if !hasSupportedCredentialType {
		return errors.New("no supported public key credential parameters")
	}
	for _, format := range o.AttestationFormats {
		if !protocolidentifier.Valid(format) {
			return errors.New("attestation format identifier is invalid")
		}
	}
	for _, descriptor := range o.ExcludeCredentials {
		if err := descriptor.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// PublicKeyCredentialRequestOptions is the core assertion options model before
// any browser JSON transport encoding.
type PublicKeyCredentialRequestOptions struct {
	Challenge           Challenge
	TimeoutMilliseconds uint32
	RPID                string
	AllowCredentials    []CredentialDescriptor
	UserVerification    UserVerificationRequirement
	Hints               []PublicKeyCredentialHint
	Extensions          ExtensionInputs
}

// Validate checks the required WebAuthn request option fields.
func (o PublicKeyCredentialRequestOptions) Validate() error {
	if o.Challenge.Len() == 0 {
		return errors.New("challenge is required")
	}
	for _, descriptor := range o.AllowCredentials {
		if err := descriptor.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// ClientDataType is the collected client data type value.
type ClientDataType string

const (
	ClientDataTypeCreate ClientDataType = "webauthn.create"
	ClientDataTypeGet    ClientDataType = "webauthn.get"
)

// Known reports whether the value is known by this package.
func (t ClientDataType) Known() bool {
	switch t {
	case ClientDataTypeCreate, ClientDataTypeGet:
		return true
	default:
		return false
	}
}

// TokenBindingStatus is the reserved collected client data token binding status.
//
// Deprecated: WebAuthn Level 3 reserves tokenBinding and does not use it for
// relying-party verification.
type TokenBindingStatus string

const (
	TokenBindingPresent   TokenBindingStatus = "present"
	TokenBindingSupported TokenBindingStatus = "supported"
)

// TokenBinding is the reserved collected client data token binding member.
//
// Deprecated: WebAuthn Level 3 reserves tokenBinding and does not use it for
// relying-party verification.
type TokenBinding struct {
	Status TokenBindingStatus
	ID     string
}

// CollectedClientData is the decoded client data structure together with the
// raw clientDataJSON bytes that produced it.
type CollectedClientData struct {
	Type         ClientDataType
	Challenge    string
	Origin       string
	CrossOrigin  *bool
	TopOrigin    string
	TokenBinding *TokenBinding
	Raw          ClientDataJSON
	topOriginSet bool
}

// HasTopOrigin reports whether topOrigin was present in the serialized client
// data. It distinguishes an absent member from a present invalid empty value.
func (d CollectedClientData) HasTopOrigin() bool {
	return d.topOriginSet
}

// ValidateType checks the ceremony type at verification boundaries.
func (d CollectedClientData) ValidateType(expected ClientDataType) error {
	if d.Type != expected {
		return ValueError{Field: "client data type", Value: string(d.Type)}
	}

	return nil
}
