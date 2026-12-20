package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// software passkey for tests: it answers WebAuthn
// registration and sign-in ceremonies like a real authenticator would, so the
// server side can be tested without a browser

// authenticator data flags (WebAuthn §6.1)
const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackupState    = 0x10
	flagAttestedData   = 0x40
)

var b64u = base64.RawURLEncoding

// Authenticator holds one P-256 key, like a passkey on a phone. Its signature
// counter stays 0, like synced passkeys
type Authenticator struct {
	RPID         string
	Origin       string
	CredentialID []byte
	key          *ecdsa.PrivateKey
}

// New creates a key for the relying party rpID used from origin
func New(t testing.TB, rpID, origin string) *Authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("passkeytest: generate key: %v", err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatalf("passkeytest: credential id: %v", err)
	}
	return &Authenticator{RPID: rpID, Origin: origin, CredentialID: id, key: key}
}

// RegisterOpts changes what the authenticator answers to a registration
type RegisterOpts struct {
	// RK is reported in the credProps extension, nil leaves credProps out
	RK *bool
	// BackupEligible sets the BE+BS flags, modelling a synced (multi-device)
	// passkey. The flag is immutable, so a key registered this way must sign
	// with it too. Left false, the key is device-bound (single-device).
	BackupEligible bool
}

// Register answers navigator.credentials.create() for the base64url
// challenge from the registration options, as the JSON body the page posts
func (a *Authenticator) Register(t testing.TB, challenge string, o RegisterOpts) []byte {
	t.Helper()
	pub, err := a.key.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("passkeytest: public key: %v", err)
	}
	point := pub.Bytes() // 0x04 || X || Y
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.EllipticKey),
			Algorithm: int64(webauthncose.AlgES256),
		},
		Curve:  int64(webauthncose.P256),
		XCoord: point[1:33],
		YCoord: point[33:65],
	})
	if err != nil {
		t.Fatalf("passkeytest: encode public key: %v", err)
	}

	regFlags := byte(flagUserPresent | flagUserVerified | flagAttestedData)
	if o.BackupEligible {
		regFlags |= flagBackupEligible | flagBackupState
	}
	authData := a.authData(regFlags, 0)
	authData = append(authData, make([]byte, 16)...) // AAGUID, none
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.CredentialID)))
	authData = append(authData, a.CredentialID...)
	authData = append(authData, cose...)

	attObj, err := webauthncbor.Marshal(struct {
		Fmt      string         `cbor:"fmt"`
		AttStmt  map[string]any `cbor:"attStmt"`
		AuthData []byte         `cbor:"authData"`
	}{Fmt: "none", AttStmt: map[string]any{}, AuthData: authData})
	if err != nil {
		t.Fatalf("passkeytest: encode attestation: %v", err)
	}

	body := map[string]any{
		"id":    b64u.EncodeToString(a.CredentialID),
		"rawId": b64u.EncodeToString(a.CredentialID),
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": b64u.EncodeToString(attObj),
			"clientDataJSON":    b64u.EncodeToString(a.clientData(t, "webauthn.create", challenge, a.Origin)),
		},
	}
	if o.RK != nil {
		body["clientExtensionResults"] = map[string]any{"credProps": map[string]any{"rk": *o.RK}}
	}
	return mustJSON(t, body)
}

// SignOpts changes what the authenticator answers to a sign-in
type SignOpts struct {
	// UserHandle overrides the user handle, the user's ID it was registered for
	UserHandle []byte
	// NoUserVerification leaves the UV flag off: touched, but no PIN or biometric
	NoUserVerification bool
	// Origin overrides the origin, as a phishing site would send
	Origin string
	// BackupEligible sets the BE+BS flags in the assertion, modelling a
	// synced passkey. Must match how the key was registered.
	BackupEligible bool
	// Counter is the signature counter in the assertion. 0 (the default)
	// models a synced passkey that never counts; a real device-bound key
	// raises it each use, and a value that does not advance past the stored
	// one is how a cloned authenticator is detected.
	Counter uint32
}

// Sign answers navigator.credentials.get() for the base64url challenge, as
// the JSON body the login page posts
func (a *Authenticator) Sign(t testing.TB, challenge string, userHandle []byte, o SignOpts) []byte {
	t.Helper()
	flags := byte(flagUserPresent | flagUserVerified)
	if o.NoUserVerification {
		flags = flagUserPresent
	}
	if o.BackupEligible {
		flags |= flagBackupEligible | flagBackupState
	}
	origin := a.Origin
	if o.Origin != "" {
		origin = o.Origin
	}
	if o.UserHandle != nil {
		userHandle = o.UserHandle
	}

	authData := a.authData(flags, o.Counter)
	clientData := a.clientData(t, "webauthn.get", challenge, origin)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatalf("passkeytest: sign: %v", err)
	}

	return mustJSON(t, map[string]any{
		"id":    b64u.EncodeToString(a.CredentialID),
		"rawId": b64u.EncodeToString(a.CredentialID),
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": b64u.EncodeToString(authData),
			"clientDataJSON":    b64u.EncodeToString(clientData),
			"signature":         b64u.EncodeToString(sig),
			"userHandle":        b64u.EncodeToString(userHandle),
		},
	})
}

// authData is the RP ID hash, the flags and the signature counter
func (a *Authenticator) authData(flags byte, counter uint32) []byte {
	rpHash := sha256.Sum256([]byte(a.RPID))
	out := append([]byte{}, rpHash[:]...)
	out = append(out, flags)
	return binary.BigEndian.AppendUint32(out, counter)
}

func (a *Authenticator) clientData(t testing.TB, typ, challenge, origin string) []byte {
	return mustJSON(t, map[string]any{
		"type":        typ,
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("passkeytest: encode json: %v", err)
	}
	return b
}
