package sdjwt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// helpers

func mustIssuerSigner(t *testing.T) (*rsa.PrivateKey, jose.Signer) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: key}, nil)
	if err != nil {
		t.Fatalf("create issuer signer: %v", err)
	}
	return key, sig
}

func mustHolderKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate holder key: %v", err)
	}
	return key
}

func keyBinding(holderKey *rsa.PrivateKey, nonce string) *PresentOptions {
	return &PresentOptions{KeyBinding: &KeyBindingOptions{
		Key:      jose.SigningKey{Algorithm: jose.RS256, Key: holderKey},
		Audience: "https://verifier.example.com",
		Nonce:    nonce,
	}}
}

// ---------------------------------------------------------------------------
// SD() wrapper
// ---------------------------------------------------------------------------

func TestSD(t *testing.T) {
	v := SD("hello")
	if v.val != "hello" {
		t.Errorf("expected value 'hello', got %v", v.val)
	}
}

// ---------------------------------------------------------------------------
// Disclosure
// ---------------------------------------------------------------------------

func TestDisclosure_Encode_WithClaimName(t *testing.T) {
	d := Disclosure{salt: "test-salt", claimName: "name", value: "John"}
	encoded := d.Encode()
	if encoded == "" {
		t.Fatal("expected non-empty encoding")
	}
	// Calling again should return cached value.
	if d.Encode() != encoded {
		t.Error("Encode() not idempotent")
	}
}

func TestDisclosure_Encode_ArrayElement(t *testing.T) {
	d := Disclosure{salt: "test-salt", value: "FR"}
	encoded := d.Encode()
	if encoded == "" {
		t.Fatal("expected non-empty encoding")
	}
}

func TestDisclosure_Digest_SHA256(t *testing.T) {
	d := Disclosure{salt: "test-salt", claimName: "claim", value: "value"}
	digest, err := d.Digest(sha256.New())
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if len(digest) != 43 {
		t.Errorf("expected SHA-256 digest length 43, got %d", len(digest))
	}
}

func TestDisclosure_Digest_SHA512(t *testing.T) {
	d := Disclosure{salt: "test-salt", claimName: "claim", value: "value"}
	digest, err := d.Digest(sha512.New())
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if len(digest) != 86 {
		t.Errorf("expected SHA-512 digest length 86, got %d", len(digest))
	}
}

// ---------------------------------------------------------------------------
// Builder — simple SD
// ---------------------------------------------------------------------------

func TestBuilder_SimpleSD(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{
			"iss":  "https://issuer.example.com",
			"name": SD("John Doe"),
		},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	disclosures := sdJWT.Disclosures()
	if len(disclosures) != 1 {
		t.Fatalf("expected 1 disclosure, got %d", len(disclosures))
	}
	if disclosures[0].ClaimName() != "name" {
		t.Errorf("expected claim name 'name', got %q", disclosures[0].ClaimName())
	}
	if disclosures[0].Value() != "John Doe" {
		t.Errorf("expected value 'John Doe', got %v", disclosures[0].Value())
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims["name"] != "John Doe" {
		t.Errorf("expected name 'John Doe', got %v", claims["name"])
	}
}

// ---------------------------------------------------------------------------
// Builder — Serialize returns only a string
// ---------------------------------------------------------------------------

func TestBuilder_Serialize(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Claims(
		map[string]any{
			"iss":  "https://issuer.example.com",
			"name": SD("John Doe"),
		},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	if !strings.Contains(serialized, "~") {
		t.Error("serialized SD-JWT must contain '~'")
	}
}

// ---------------------------------------------------------------------------
// Builder — multiple claims sources
// ---------------------------------------------------------------------------

func TestBuilder_MultipleClaimsSources(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		jwt.Claims{Issuer: "https://issuer.example.com", Subject: "sub-1"},
		map[string]any{
			"name":  SD("Alice"),
			"email": SD("alice@example.com"),
		},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	if len(sdJWT.Disclosures()) != 2 {
		t.Fatalf("expected 2 disclosures, got %d", len(sdJWT.Disclosures()))
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims["iss"] != "https://issuer.example.com" {
		t.Errorf("unexpected iss: %v", claims["iss"])
	}
	if claims["name"] != "Alice" {
		t.Errorf("unexpected name: %v", claims["name"])
	}
	if claims["email"] != "alice@example.com" {
		t.Errorf("unexpected email: %v", claims["email"])
	}
}

// ---------------------------------------------------------------------------
// Builder — array SD
// ---------------------------------------------------------------------------

func TestBuilder_ArraySD(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{
			"iss":           "https://issuer.example.com",
			"nationalities": []any{"US", SD("FR"), "DE"},
		},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	disclosures := sdJWT.Disclosures()
	if len(disclosures) != 1 {
		t.Fatalf("expected 1 disclosure, got %d", len(disclosures))
	}
	if disclosures[0].ClaimName() != "" {
		t.Errorf("array element disclosure must have empty claim name, got %q", disclosures[0].ClaimName())
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}

	nats, ok := claims["nationalities"].([]any)
	if !ok {
		t.Fatal("nationalities is not []any")
	}
	if len(nats) != 3 {
		t.Fatalf("expected 3 nationalities, got %d", len(nats))
	}
	if nats[0] != "US" || nats[1] != "FR" || nats[2] != "DE" {
		t.Errorf("unexpected nationalities: %v", nats)
	}
}

// ---------------------------------------------------------------------------
// Builder — nested SD (sub-claim SD within a non-SD parent)
// ---------------------------------------------------------------------------

func TestBuilder_NestedSD(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{
			"iss": "https://issuer.example.com",
			"address": map[string]any{
				"street": SD("123 Main St"),
				"city":   "Anytown",
			},
		},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	disclosures := sdJWT.Disclosures()
	if len(disclosures) != 1 {
		t.Fatalf("expected 1 disclosure for nested SD, got %d", len(disclosures))
	}
	if disclosures[0].ClaimName() != "street" {
		t.Errorf("expected claim name 'street', got %q", disclosures[0].ClaimName())
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}

	addr, ok := claims["address"].(map[string]any)
	if !ok {
		t.Fatal("address is not a map")
	}
	if addr["street"] != "123 Main St" {
		t.Errorf("unexpected street: %v", addr["street"])
	}
	if addr["city"] != "Anytown" {
		t.Errorf("unexpected city: %v", addr["city"])
	}
}

// ---------------------------------------------------------------------------
// Builder — fully SD outer claim containing nested SD inner claims
// ---------------------------------------------------------------------------

func TestBuilder_FullySDNestedSD(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{
			"iss": "https://issuer.example.com",
			"address": SD(map[string]any{
				"street": SD("123 Main St"),
				"city":   "Anytown",
			}),
		},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	// 2 disclosures: address + street.
	if len(sdJWT.Disclosures()) != 2 {
		t.Fatalf("expected 2 disclosures, got %d", len(sdJWT.Disclosures()))
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}

	addr, ok := claims["address"].(map[string]any)
	if !ok {
		t.Fatal("address is not a map")
	}
	if addr["street"] != "123 Main St" {
		t.Errorf("unexpected street: %v", addr["street"])
	}
	if addr["city"] != "Anytown" {
		t.Errorf("unexpected city: %v", addr["city"])
	}
}

// ---------------------------------------------------------------------------
// Builder — _sd_alg is set and correct
// ---------------------------------------------------------------------------

func TestBuilder_SDAlgInJWT(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Hash(sha512.New()).Claims(
		map[string]any{"x": SD("y")},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var rawClaims map[string]any
	if err := sdJWT.IssuerJWT().UnsafeClaimsWithoutVerification(&rawClaims); err != nil {
		t.Fatalf("UnsafeClaimsWithoutVerification: %v", err)
	}
	if rawClaims["_sd_alg"] != "sha-512" {
		t.Errorf("expected _sd_alg 'sha-512', got %v", rawClaims["_sd_alg"])
	}
}

// ---------------------------------------------------------------------------
// Builder — decoys
// ---------------------------------------------------------------------------

func TestBuilder_Decoys(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Decoys(3).Claims(
		map[string]any{
			"iss":  "https://issuer.example.com",
			"name": SD("Bob"),
		},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	// Only 1 real disclosure is present in the serialized form.
	if len(sdJWT.Disclosures()) != 1 {
		t.Fatalf("expected 1 disclosure, got %d", len(sdJWT.Disclosures()))
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims["name"] != "Bob" {
		t.Errorf("expected name 'Bob', got %v", claims["name"])
	}
}

// ---------------------------------------------------------------------------
// Builder — deterministic salt (for testing)
// ---------------------------------------------------------------------------

func TestBuilder_DeterministicSalt(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	counter := 0
	salts := []string{"salt-a", "salt-b"}
	saltFunc := func() (string, error) {
		s := salts[counter%len(salts)]
		counter++
		return s, nil
	}

	sdJWT, err := Signed(sig).SaltFunc(saltFunc).Claims(
		map[string]any{"a": SD("1"), "b": SD("2")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	for _, d := range sdJWT.Disclosures() {
		if d.Salt() != "salt-a" && d.Salt() != "salt-b" {
			t.Errorf("unexpected salt: %s", d.Salt())
		}
	}
}

// ---------------------------------------------------------------------------
// ParseSigned
// ---------------------------------------------------------------------------

func TestParseSigned_InvalidInput(t *testing.T) {
	cases := []struct {
		input string
		msg   string
	}{
		{"", "invalid SD-JWT"},
		{"no.tilde.here", "invalid SD-JWT"},
		{"bad~disclosure~", "failed to parse issuer JWT"},
	}
	for _, tc := range cases {
		_, err := ParseSigned(tc.input, []jose.SignatureAlgorithm{jose.PS256})
		if err == nil {
			t.Errorf("expected error for input %q, got nil", tc.input)
			continue
		}
		if !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("expected error containing %q, got: %v", tc.msg, err)
		}
	}
}

func TestParseSigned_WithKeyBindingJWT(t *testing.T) {
	issuerKey, issuerSig := mustIssuerSigner(t)
	holderKey := mustHolderKey(t)

	serialized, err := Signed(issuerSig).Claims(
		map[string]any{"iss": "https://issuer.example.com", "name": SD("Alice")},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	presentation, err := sdJWT.Present(sdJWT.Disclosures(), keyBinding(holderKey, "nonce-1"))
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	parsed, err := ParseSigned(presentation, []jose.SignatureAlgorithm{jose.PS256, jose.RS256})
	if err != nil {
		t.Fatalf("ParseSigned presentation: %v", err)
	}
	if parsed.KeyBindingJWT() == nil {
		t.Error("expected non-nil key binding JWT")
	}

	var claims map[string]any
	if err := parsed.Claims(issuerKey.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims["name"] != "Alice" {
		t.Errorf("expected name 'Alice', got %v", claims["name"])
	}
}

// ---------------------------------------------------------------------------
// SDJWT.Hash
// ---------------------------------------------------------------------------

func TestSDJWT_Hash(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Claims(
		map[string]any{"iss": "https://issuer.example.com"},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	// No disclosures in this JWT, so hash covers just issuerJWT~.
	h, err := sdJWT.Hash(nil)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if h == "" {
		t.Error("expected non-empty hash")
	}
	// Deterministic with the same disclosure set.
	h2, _ := sdJWT.Hash(nil)
	if h != h2 {
		t.Error("Hash() is not deterministic")
	}
}

// ---------------------------------------------------------------------------
// SDJWT.DisclosureByName / DisclosuresByNames
// ---------------------------------------------------------------------------

func TestSDJWT_DisclosureLookup(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Claims(
		map[string]any{
			"name":  SD("Alice"),
			"email": SD("alice@example.com"),
			"phone": SD("+1111111111"),
		},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	d, ok := sdJWT.DisclosureByName("name")
	if !ok {
		t.Fatal("DisclosureByName('name') returned false")
	}
	if d.Value() != "Alice" {
		t.Errorf("expected value 'Alice', got %v", d.Value())
	}

	if _, ok := sdJWT.DisclosureByName("nonexistent"); ok {
		t.Error("expected false for unknown name")
	}

	selected := sdJWT.DisclosuresByNames("name", "phone")
	if len(selected) != 2 {
		t.Errorf("expected 2 disclosures, got %d", len(selected))
	}
}

// ---------------------------------------------------------------------------
// Selective presentation
// ---------------------------------------------------------------------------

func TestSDJWT_SelectivePresentation(t *testing.T) {
	issuerKey, issuerSig := mustIssuerSigner(t)

	serialized, err := Signed(issuerSig).Claims(
		jwt.Claims{
			Issuer:  "https://issuer.example.com",
			Subject: "user-1",
			Expiry:  jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		map[string]any{
			"name":  SD("Alice"),
			"email": SD("alice@example.com"),
			"phone": SD("+1111111111"),
		},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	// Holder receives and presents only name + email.
	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	selected := sdJWT.DisclosuresByNames("name", "email")
	presentation, err := sdJWT.Present(selected, nil)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	// Verifier receives.
	verSDJWT, err := ParseSigned(presentation, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned presentation: %v", err)
	}
	if len(verSDJWT.Disclosures()) != 2 {
		t.Fatalf("expected 2 disclosures in presentation, got %d", len(verSDJWT.Disclosures()))
	}

	var claims map[string]any
	if err := verSDJWT.Claims(issuerKey.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims["name"] != "Alice" {
		t.Errorf("expected name 'Alice', got %v", claims["name"])
	}
	if claims["email"] != "alice@example.com" {
		t.Errorf("expected email 'alice@example.com', got %v", claims["email"])
	}
	if claims["phone"] != nil {
		t.Errorf("phone should not be present, got %v", claims["phone"])
	}
}

// ---------------------------------------------------------------------------
// Hash algorithm selection
// ---------------------------------------------------------------------------

func TestHashAlgorithmSelection(t *testing.T) {
	cases := []struct {
		h    hash.Hash
		name string
	}{
		{sha256.New(), "sha-256"},
		{sha512.New384(), "sha-384"},
		{sha512.New(), "sha-512"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, sig := mustIssuerSigner(t)

			serialized, err := Signed(sig).Hash(tc.h).Claims(
				map[string]any{"claim": SD("value")},
			).Serialize()
			if err != nil {
				t.Fatalf("Serialize: %v", err)
			}

			sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
			if err != nil {
				t.Fatalf("ParseSigned: %v", err)
			}

			var rawClaims map[string]any
			if err := sdJWT.IssuerJWT().UnsafeClaimsWithoutVerification(&rawClaims); err != nil {
				t.Fatalf("UnsafeClaimsWithoutVerification: %v", err)
			}
			if rawClaims["_sd_alg"] != tc.name {
				t.Errorf("expected _sd_alg %q, got %v", tc.name, rawClaims["_sd_alg"])
			}

			var claims map[string]any
			if err := sdJWT.Claims(key.Public(), &claims); err != nil {
				t.Fatalf("Claims: %v", err)
			}
			if claims["claim"] != "value" {
				t.Errorf("unexpected claim value: %v", claims["claim"])
			}
		})
	}
}

// ---------------------------------------------------------------------------
// UnsafeClaims
// ---------------------------------------------------------------------------

func TestSDJWT_UnsafeClaims(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Claims(
		map[string]any{"iss": "https://issuer.example.com", "name": SD("Bob")},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var claims map[string]any
	if err := sdJWT.UnsafeClaims(&claims); err != nil {
		t.Fatalf("UnsafeClaims: %v", err)
	}
	if claims["name"] != "Bob" {
		t.Errorf("expected name 'Bob', got %v", claims["name"])
	}
}

// ---------------------------------------------------------------------------
// Token()
// ---------------------------------------------------------------------------

func TestBuilder_Token(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{"iss": "https://issuer.example.com", "name": SD("Carol")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if sdJWT == nil {
		t.Fatal("expected non-nil SDJWT")
	}
	if len(sdJWT.Disclosures()) != 1 {
		t.Fatalf("expected 1 disclosure, got %d", len(sdJWT.Disclosures()))
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if claims["name"] != "Carol" {
		t.Errorf("expected name 'Carol', got %v", claims["name"])
	}
}

// ---------------------------------------------------------------------------
// Full end-to-end: issuer → holder → verifier
// ---------------------------------------------------------------------------

func TestFullEndToEnd(t *testing.T) {
	issuerKey, issuerSig := mustIssuerSigner(t)
	holderKey := mustHolderKey(t)

	// Issuance.
	serialized, err := Signed(issuerSig).Claims(
		jwt.Claims{
			Issuer:  "https://issuer.example.com",
			Subject: "user-42",
			Expiry:  jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		map[string]any{
			"name":  SD("John Doe"),
			"email": SD("john@example.com"),
			"address": map[string]any{
				"street": SD("123 Main St"),
				"city":   "Anytown",
			},
			"nationalities": []any{"US", SD("FR"), "DE"},
			"cnf": map[string]any{
				"jwk": jose.JSONWebKey{Key: holderKey.Public()},
			},
		},
	).Serialize()
	if err != nil {
		t.Fatalf("Issuance Serialize: %v", err)
	}

	// Holder: parse and verify all claims.
	holderSDJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("Holder ParseSigned: %v", err)
	}

	var holderClaims map[string]any
	if err := holderSDJWT.Claims(issuerKey.Public(), &holderClaims); err != nil {
		t.Fatalf("Holder Claims: %v", err)
	}

	// Holder selects name + address and the French nationality.
	selected := make([]Disclosure, 0)
	for _, d := range holderSDJWT.Disclosures() {
		switch d.ClaimName() {
		case "name", "address", "street":
			selected = append(selected, d)
		case "": // array element — include FR
			if fmt.Sprintf("%v", d.Value()) == "FR" {
				selected = append(selected, d)
			}
		}
	}

	presentation, err := holderSDJWT.Present(selected, keyBinding(holderKey, "nonce-abc"))
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	// Verifier.
	verSDJWT, err := ParseSigned(presentation, []jose.SignatureAlgorithm{jose.PS256, jose.RS256})
	if err != nil {
		t.Fatalf("Verifier ParseSigned: %v", err)
	}
	if verSDJWT.KeyBindingJWT() == nil {
		t.Fatal("expected key binding JWT")
	}

	var verClaims map[string]any
	var cnfWrapper struct {
		Cnf struct {
			JWK jose.JSONWebKey `json:"jwk"`
		} `json:"cnf"`
	}
	if err := verSDJWT.Claims(issuerKey.Public(), &verClaims, &cnfWrapper); err != nil {
		t.Fatalf("Verifier Claims: %v", err)
	}

	if verClaims["name"] != "John Doe" {
		t.Errorf("expected name 'John Doe', got %v", verClaims["name"])
	}
	if verClaims["email"] != nil {
		t.Errorf("email should not be present, got %v", verClaims["email"])
	}

	addr, ok := verClaims["address"].(map[string]any)
	if !ok {
		t.Fatal("address is not a map")
	}
	if addr["street"] != "123 Main St" {
		t.Errorf("expected street '123 Main St', got %v", addr["street"])
	}
	if addr["city"] != "Anytown" {
		t.Errorf("expected city 'Anytown', got %v", addr["city"])
	}

	nats, ok := verClaims["nationalities"].([]any)
	if !ok {
		t.Fatal("nationalities is not []any")
	}
	found := false
	for _, n := range nats {
		if n == "FR" {
			found = true
		}
	}
	if !found {
		t.Errorf("FR not found in nationalities: %v", nats)
	}

	if err := verSDJWT.VerifyKeyBinding(cnfWrapper.Cnf.JWK.Public().Key, KeyBindingVerifyOptions{
		Audience: "https://verifier.example.com",
		Nonce:    "nonce-abc",
		MaxAge:   time.Minute,
	}); err != nil {
		t.Fatalf("VerifyKeyBinding: %v", err)
	}
}

// ---------------------------------------------------------------------------
// No SD values → no _sd_alg set
// ---------------------------------------------------------------------------

func TestBuilder_NoSD_NoSDAlg(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{"iss": "https://issuer.example.com", "sub": "123"},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if len(sdJWT.Disclosures()) != 0 {
		t.Errorf("expected 0 disclosures, got %d", len(sdJWT.Disclosures()))
	}

	var claims map[string]any
	if err := sdJWT.Claims(key.Public(), &claims); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if _, hasSDAlg := claims["_sd_alg"]; hasSDAlg {
		t.Error("_sd_alg should not be present when there are no disclosures")
	}
}

// ---------------------------------------------------------------------------
// Disclosure encoding format — spec §5.2
// The disclosure MUST be a base64url-encoded JSON array:
//   - [salt, claimName, value]  for object claims  (3 elements)
//   - [salt, value]             for array elements  (2 elements)
// ---------------------------------------------------------------------------

func TestDisclosure_Encode_SpecFormat_ObjectClaim(t *testing.T) {
	d := Disclosure{salt: "test-salt", claimName: "name", value: "Alice"}
	encoded := d.Encode()

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("Encode() output is not valid base64url: %v", err)
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatalf("base64url-decoded disclosure is not valid JSON: %v", err)
	}
	if len(arr) != 3 {
		t.Fatalf("object-claim disclosure must have 3 elements, got %d: %v", len(arr), arr)
	}
	if arr[0] != "test-salt" {
		t.Errorf("arr[0] (salt) = %v, want %q", arr[0], "test-salt")
	}
	if arr[1] != "name" {
		t.Errorf("arr[1] (claimName) = %v, want %q", arr[1], "name")
	}
	if arr[2] != "Alice" {
		t.Errorf("arr[2] (value) = %v, want %q", arr[2], "Alice")
	}
}

func TestDisclosure_Encode_SpecFormat_ArrayElement(t *testing.T) {
	d := Disclosure{salt: "test-salt", value: "FR"} // no claimName → array element
	encoded := d.Encode()

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("Encode() output is not valid base64url: %v", err)
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatalf("base64url-decoded disclosure is not valid JSON: %v", err)
	}
	if len(arr) != 2 {
		t.Fatalf("array-element disclosure must have 2 elements, got %d: %v", len(arr), arr)
	}
	if arr[0] != "test-salt" {
		t.Errorf("arr[0] (salt) = %v, want %q", arr[0], "test-salt")
	}
	if arr[1] != "FR" {
		t.Errorf("arr[1] (value) = %v, want %q", arr[1], "FR")
	}
}

// ---------------------------------------------------------------------------
// Digest computation — spec §5.1
// The hash input MUST be the US-ASCII bytes of the base64url-encoded
// disclosure string, not the raw JSON or decoded bytes.
// ---------------------------------------------------------------------------

func TestDisclosure_Digest_InputIsEncodedString(t *testing.T) {
	d := Disclosure{salt: "test-salt", claimName: "name", value: "Alice"}
	encoded := d.Encode()

	// Manually compute expected digest: sha256 of the base64url-encoded string.
	h := sha256.New()
	h.Write([]byte(encoded)) // input MUST be the encoded string, not raw JSON
	expected := base64.RawURLEncoding.EncodeToString(h.Sum(nil))

	got, err := d.Digest(sha256.New())
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if got != expected {
		t.Errorf("Digest() = %q\nwant      %q\n(digest must be sha256 of base64url string, not raw JSON)", got, expected)
	}
}

func TestDisclosure_Digest_Idempotent(t *testing.T) {
	d := Disclosure{salt: "test-salt", claimName: "claim", value: "value"}
	h := sha256.New()

	d1, err := d.Digest(h)
	if err != nil {
		t.Fatalf("first Digest: %v", err)
	}
	d2, err := d.Digest(h)
	if err != nil {
		t.Fatalf("second Digest: %v", err)
	}
	if d1 != d2 {
		t.Errorf("Digest() is not idempotent: %q != %q", d1, d2)
	}
}

// ---------------------------------------------------------------------------
// Duplicate digest in _sd — spec §6.1 MUST reject
// "the same digest value MUST NOT appear more than once"
// ---------------------------------------------------------------------------

func TestClaims_DuplicateDigestInSDArray_Rejected(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	d := Disclosure{salt: "salt-dup", claimName: "name", value: "Alice"}
	digest, err := d.Digest(sha256.New())
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	// Craft an issuer JWT where the same digest appears twice in _sd.
	issuerJWT, err := jwt.Signed(sig).Claims(map[string]any{
		"_sd":     []any{digest, digest}, // duplicate!
		"_sd_alg": "sha-256",
	}).Serialize()
	if err != nil {
		t.Fatalf("build issuer JWT: %v", err)
	}
	crafted := issuerJWT + "~" + d.Encode() + "~"

	parsed, err := ParseSigned(crafted, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var claims map[string]any
	if err := parsed.Claims(key.Public(), &claims); err == nil {
		t.Error("expected error when the same digest appears twice in _sd, got nil")
	}
}

// ---------------------------------------------------------------------------
// Claim name collision — spec §6.1 MUST reject
// A disclosed claim name MUST NOT already exist at the same level.
// ---------------------------------------------------------------------------

func TestClaims_ClaimNameCollision_Rejected(t *testing.T) {
	key, sig := mustIssuerSigner(t)

	// Disclosure for "name": "Bob".
	d := Disclosure{salt: "salt-col", claimName: "name", value: "Bob"}
	digest, err := d.Digest(sha256.New())
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	// Issuer JWT has "name": "Alice" as a plain claim AND the digest for "name": "Bob" in _sd.
	issuerJWT, err := jwt.Signed(sig).Claims(map[string]any{
		"name":    "Alice", // plain claim
		"_sd":     []any{digest},
		"_sd_alg": "sha-256",
	}).Serialize()
	if err != nil {
		t.Fatalf("build issuer JWT: %v", err)
	}
	crafted := issuerJWT + "~" + d.Encode() + "~"

	parsed, err := ParseSigned(crafted, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var claims map[string]any
	if err := parsed.Claims(key.Public(), &claims); err == nil {
		t.Error("expected error when disclosed claim name collides with existing plain claim, got nil")
	}
}

// ---------------------------------------------------------------------------
// Signature verification — wrong key MUST be rejected
// ---------------------------------------------------------------------------

func TestClaims_WrongKey_ReturnsError(t *testing.T) {
	_, issuerSig := mustIssuerSigner(t)
	wrongKey, _ := mustIssuerSigner(t)

	sdJWT, err := Signed(issuerSig).Claims(
		map[string]any{"sub": "user-1", "name": SD("Alice")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	var claims map[string]any
	if err := sdJWT.Claims(wrongKey.Public(), &claims); err == nil {
		t.Error("expected error when verifying with wrong key, got nil")
	}
}

// ---------------------------------------------------------------------------
// _sd_alg MUST appear only at the top level — spec §5.4
// Nested objects that contain SD claims must NOT repeat _sd_alg.
// ---------------------------------------------------------------------------

func TestBuilder_SDAlg_OnlyAtTopLevel(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Claims(
		map[string]any{
			"sub": "user-1",
			"address": map[string]any{
				"street": SD("123 Main St"),
				"city":   "Anytown",
			},
		},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var raw map[string]any
	if err := sdJWT.IssuerJWT().UnsafeClaimsWithoutVerification(&raw); err != nil {
		t.Fatalf("UnsafeClaimsWithoutVerification: %v", err)
	}

	if _, ok := raw["_sd_alg"]; !ok {
		t.Error("_sd_alg must be present at the top level")
	}

	addr, ok := raw["address"].(map[string]any)
	if !ok {
		t.Fatalf("address not found or not a map in raw JWT")
	}
	if _, ok := addr["_sd_alg"]; ok {
		t.Error("_sd_alg MUST NOT appear inside nested objects, only at the top level")
	}
}

// ---------------------------------------------------------------------------
// No SD values → _sd MUST also be absent — spec §5.4
// ---------------------------------------------------------------------------

func TestBuilder_NoSD_NoSDArray(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	serialized, err := Signed(sig).Claims(
		map[string]any{"iss": "https://issuer.example.com", "sub": "123"},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var raw map[string]any
	if err := sdJWT.IssuerJWT().UnsafeClaimsWithoutVerification(&raw); err != nil {
		t.Fatalf("UnsafeClaimsWithoutVerification: %v", err)
	}
	if _, ok := raw["_sd"]; ok {
		t.Error("_sd MUST NOT be present in the JWT when there are no SD claims")
	}
	if _, ok := raw["_sd_alg"]; ok {
		t.Error("_sd_alg MUST NOT be present in the JWT when there are no SD claims")
	}
}

// ---------------------------------------------------------------------------
// Presentation format — spec §5.5
// Format without KB-JWT: <JWT>~<d1>~...~<dN>~   (trailing tilde, empty last segment)
// Format with KB-JWT:    <JWT>~<d1>~...~<dN>~<KB-JWT>   (no trailing tilde)
// ---------------------------------------------------------------------------

func TestPresent_Format_NoKBJWT(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{"a": SD("1"), "b": SD("2")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	presentation, err := sdJWT.Present(sdJWT.Disclosures(), nil)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	if !strings.HasSuffix(presentation, "~") {
		t.Errorf("presentation without KB-JWT must end with '~', got: ...%q", presentation[max(0, len(presentation)-20):])
	}

	parts := strings.Split(presentation, "~")
	// [issuerJWT, d1, d2, ""] → 4 parts
	if len(parts) != 4 {
		t.Errorf("expected 4 tilde-separated parts (issuerJWT + 2 disclosures + empty), got %d", len(parts))
	}
	if parts[len(parts)-1] != "" {
		t.Errorf("last segment after trailing '~' must be empty, got %q", parts[len(parts)-1])
	}
}

func TestPresent_Format_WithKBJWT(t *testing.T) {
	_, issuerSig := mustIssuerSigner(t)
	holderKey := mustHolderKey(t)

	sdJWT, err := Signed(issuerSig).Claims(
		map[string]any{"x": SD("y")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	presentation, err := sdJWT.Present(sdJWT.Disclosures(), keyBinding(holderKey, "n1"))
	if err != nil {
		t.Fatalf("Present: %v", err)
	}

	if strings.HasSuffix(presentation, "~") {
		t.Error("presentation with KB-JWT must NOT end with '~'")
	}

	parts := strings.Split(presentation, "~")
	// [issuerJWT, d1, kbJWT] → 3 parts
	if len(parts) != 3 {
		t.Errorf("expected 3 tilde-separated parts (issuerJWT + 1 disclosure + KB-JWT), got %d", len(parts))
	}
	kbJWT, err := jwt.ParseSigned(parts[len(parts)-1], []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("last part must be the KB-JWT: %v", err)
	}
	if typ := kbJWT.Headers[0].ExtraHeaders["typ"]; typ != "kb+jwt" {
		t.Errorf("KB-JWT typ = %v, want kb+jwt", typ)
	}
}

func TestPresent_NoDisclosures(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	sdJWT, err := Signed(sig).Claims(
		map[string]any{"name": SD("Alice"), "email": SD("a@b.com")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	// Present with no disclosures — holder reveals nothing.
	presentation, err := sdJWT.Present(nil, nil)
	if err != nil {
		t.Fatalf("Present(nil): %v", err)
	}
	// Must still have the trailing tilde: <issuerJWT>~
	if !strings.HasSuffix(presentation, "~") {
		t.Error("presentation with no disclosures must still end with '~'")
	}
	parts := strings.Split(presentation, "~")
	if len(parts) != 2 || parts[1] != "" {
		t.Errorf("expected '<issuerJWT>~' (2 parts), got %d parts: %v", len(parts), parts)
	}
}

func TestPresent_KeyBindingRequiresKeyAudienceAndNonce(t *testing.T) {
	_, sig := mustIssuerSigner(t)
	holderKey := mustHolderKey(t)

	sdJWT, err := Signed(sig).Claims(map[string]any{"name": SD("Alice")}).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	key := jose.SigningKey{Algorithm: jose.RS256, Key: holderKey}
	cases := map[string]KeyBindingOptions{
		"no key":      {Audience: "https://verifier.example.com", Nonce: "n1"},
		"no audience": {Key: key, Nonce: "n1"},
		"no nonce":    {Key: key, Audience: "https://verifier.example.com"},
	}
	for name, kb := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := sdJWT.Present(sdJWT.Disclosures(), &PresentOptions{KeyBinding: &kb}); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// VerifyKeyBinding
// ---------------------------------------------------------------------------

func TestVerifyKeyBinding(t *testing.T) {
	_, issuerSig := mustIssuerSigner(t)
	holderKey := mustHolderKey(t)
	otherKey := mustHolderKey(t)

	sdJWT, err := Signed(issuerSig).Claims(
		map[string]any{"name": SD("Alice"), "email": SD("alice@example.com")},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	selected := sdJWT.DisclosuresByNames("name")

	present := func(t *testing.T, opts *PresentOptions) string {
		t.Helper()
		presentation, err := sdJWT.Present(selected, opts)
		if err != nil {
			t.Fatalf("Present: %v", err)
		}
		return presentation
	}
	valid := present(t, keyBinding(holderKey, "nonce-1"))
	old := keyBinding(holderKey, "nonce-1")
	old.KeyBinding.IssuedAt = time.Now().Add(-time.Hour)

	// Adding a disclosure after signing must break the sd_hash.
	email, _ := sdJWT.DisclosureByName("email")
	tampered := strings.Replace(valid, "~"+selected[0].Encode()+"~", "~"+selected[0].Encode()+"~"+email.Encode()+"~", 1)

	opts := KeyBindingVerifyOptions{Audience: "https://verifier.example.com", Nonce: "nonce-1", MaxAge: time.Minute}
	cases := []struct {
		name         string
		presentation string
		key          any
		opts         KeyBindingVerifyOptions
		wantErr      string
	}{
		{name: "valid", presentation: valid, key: &holderKey.PublicKey, opts: opts},
		{name: "no key binding JWT", presentation: present(t, nil), key: &holderKey.PublicKey, opts: opts, wantErr: "no key binding JWT"},
		{name: "wrong key", presentation: valid, key: &otherKey.PublicKey, opts: opts, wantErr: "failed to verify"},
		{name: "wrong audience", presentation: valid, key: &holderKey.PublicKey, opts: KeyBindingVerifyOptions{Audience: "https://other.example.com", Nonce: "nonce-1"}, wantErr: "invalid key binding JWT"},
		{name: "wrong nonce", presentation: valid, key: &holderKey.PublicKey, opts: KeyBindingVerifyOptions{Audience: "https://verifier.example.com", Nonce: "nonce-2"}, wantErr: "nonce"},
		{name: "too old", presentation: present(t, old), key: &holderKey.PublicKey, opts: opts, wantErr: "too old"},
		{name: "tampered disclosures", presentation: tampered, key: &holderKey.PublicKey, opts: opts, wantErr: "sd_hash"},
		{name: "missing audience and nonce", presentation: valid, key: &holderKey.PublicKey, opts: KeyBindingVerifyOptions{}, wantErr: "requires an audience and a nonce"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseSigned(tc.presentation, []jose.SignatureAlgorithm{jose.PS256, jose.RS256})
			if err != nil {
				t.Fatalf("ParseSigned: %v", err)
			}
			err = parsed.VerifyKeyBinding(tc.key, tc.opts)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("VerifyKeyBinding: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Decoy digests — spec §5.4, MUST appear in _sd but have no matching disclosure
// ---------------------------------------------------------------------------

func TestBuilder_Decoys_AppearInSDArray(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	const nDecoys = 3
	serialized, err := Signed(sig).Decoys(nDecoys).Claims(
		map[string]any{"name": SD("Bob")},
	).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	sdJWT, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	// 1 real disclosure in the tilde-separated string.
	if len(sdJWT.Disclosures()) != 1 {
		t.Fatalf("expected 1 real disclosure, got %d", len(sdJWT.Disclosures()))
	}

	// The _sd array in the raw JWT must contain 1 real + 3 decoy digests = 4 total.
	var raw map[string]any
	if err := sdJWT.IssuerJWT().UnsafeClaimsWithoutVerification(&raw); err != nil {
		t.Fatalf("UnsafeClaimsWithoutVerification: %v", err)
	}
	sdArr, ok := raw["_sd"].([]any)
	if !ok {
		t.Fatalf("_sd not found or not an array in raw JWT")
	}
	want := 1 + nDecoys
	if len(sdArr) != want {
		t.Errorf("_sd must contain %d digests (%d real + %d decoys), got %d", want, 1, nDecoys, len(sdArr))
	}
}

// ---------------------------------------------------------------------------
// sd_hash MUST cover the full presentation — spec §4.3.1
//
// "The sd_hash value MUST be taken over the US-ASCII bytes of the encoded
//  SD-JWT, i.e., the Issuer-signed JWT, a tilde character, and zero or more
//  Disclosures selected for presentation, each followed by a tilde character."
//
// In other words: sd_hash = hash(<issuerJWT>~<d1>~...~<dN>~)
// NOT hash(<issuerJWT>) alone.
// ---------------------------------------------------------------------------

func TestKBJWT_SDHash_MustCoverFullPresentation(t *testing.T) {
	issuerKey, issuerSig := mustIssuerSigner(t)
	holderKey := mustHolderKey(t)

	sdJWT, err := Signed(issuerSig).Claims(
		map[string]any{
			"name":  SD("Alice"),
			"email": SD("alice@example.com"),
			"cnf":   map[string]any{"jwk": jose.JSONWebKey{Key: holderKey.Public()}},
		},
	).Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}

	selected := sdJWT.DisclosuresByNames("name") // disclose only name

	// Hash() must cover <issuerJWT>~<d1>~...~<dN>~ per spec §4.3.1.
	// Verify by computing the expected value manually and comparing.
	presWithoutKB, err := sdJWT.Present(selected, nil)
	if err != nil {
		t.Fatalf("Present (for sd_hash input): %v", err)
	}
	h := sha256.New()
	h.Write([]byte(presWithoutKB)) // presWithoutKB = issuerJWT~d1~
	specSDHash := base64.RawURLEncoding.EncodeToString(h.Sum(nil))

	libSDHash, err := sdJWT.Hash(selected)
	if err != nil {
		t.Fatalf("sdJWT.Hash(): %v", err)
	}
	if libSDHash != specSDHash {
		t.Errorf(
			"sdJWT.Hash(selected) = %q\n"+
				"expected             = %q\n"+
				"Hash() must cover <issuerJWT>~<d1>~...~<dN>~ (full presentation)",
			libSDHash, specSDHash,
		)
	}

	// Present with key binding and check the KB-JWT carries the spec-compliant sd_hash.
	fullPresentation, err := sdJWT.Present(selected, keyBinding(holderKey, "nonce-1"))
	if err != nil {
		t.Fatalf("Present (full): %v", err)
	}

	parsed, err := ParseSigned(fullPresentation, []jose.SignatureAlgorithm{jose.PS256, jose.RS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	var cnf struct {
		Cnf struct {
			JWK jose.JSONWebKey `json:"jwk"`
		} `json:"cnf"`
	}
	if err := parsed.Claims(issuerKey.Public(), &cnf); err != nil {
		t.Fatalf("issuer Claims: %v", err)
	}

	var kbClaims map[string]any
	if err := parsed.KeyBindingJWT().Claims(cnf.Cnf.JWK.Public(), &kbClaims); err != nil {
		t.Fatalf("KB-JWT Claims: %v", err)
	}
	if kbClaims["sd_hash"] != specSDHash {
		t.Errorf("sd_hash in KB-JWT = %v, want %q", kbClaims["sd_hash"], specSDHash)
	}

	// Verify the sd_hash is specific to the selected disclosures:
	// a different disclosure selection must produce a different sd_hash.
	selected2 := sdJWT.DisclosuresByNames("name", "email")
	presWithoutKB2, _ := sdJWT.Present(selected2, nil)
	h2 := sha256.New()
	h2.Write([]byte(presWithoutKB2))
	specSDHash2 := base64.RawURLEncoding.EncodeToString(h2.Sum(nil))
	if specSDHash == specSDHash2 {
		t.Error("sd_hash must differ when different disclosures are selected")
	}
}

// ---------------------------------------------------------------------------
// ParseSigned — invalid disclosure element count
// ---------------------------------------------------------------------------

func TestParseSigned_DisclosureWrongElementCount(t *testing.T) {
	_, sig := mustIssuerSigner(t)

	// Build a real issuer JWT first (needs valid JWT structure).
	realToken, err := jwt.Signed(sig).Claims(map[string]any{"sub": "u1"}).Serialize()
	if err != nil {
		t.Fatalf("build JWT: %v", err)
	}

	for _, tc := range []struct {
		name string
		arr  []any
	}{
		{"1 element", []any{"only-salt"}},
		{"4 elements", []any{"salt", "name", "value", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(tc.arr)
			badDisclosure := base64.RawURLEncoding.EncodeToString(b)
			crafted := realToken + "~" + badDisclosure + "~"

			_, err := ParseSigned(crafted, []jose.SignatureAlgorithm{jose.PS256})
			if err == nil {
				t.Errorf("expected parse error for %s disclosure, got nil", tc.name)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Helper — avoids import of "builtin" max for Go <1.21
// ---------------------------------------------------------------------------

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
