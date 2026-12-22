package oidc

import (
	"slices"
	"testing"
)

// discovery must list the same amr values that the sessions use
func TestDiscovery_AMRValuesMatchWhatSessionsRecord(t *testing.T) {
	got := New(Config{BaseURL: "https://iam.example.com"}).disco.AMRValuesSupported
	// password, TOTP step, backup code / passkey step, passkey kinds, upstream sign-in
	for _, v := range []string{"pwd", "otp", "mfa", "hwk", "swk", "fed"} {
		if !slices.Contains(got, v) {
			t.Errorf("amr_values_supported %v is missing %q", got, v)
		}
	}
	if slices.Contains(got, "totp") {
		t.Errorf("amr_values_supported %v lists %q, which no session records", got, "totp")
	}
}
