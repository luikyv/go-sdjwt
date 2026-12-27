package sdjwt

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/luikyv/go-sdjwt/sdjwt"
)

func Example() {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	holderKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	// ========================= Issuance =========================
	issuerSignerOpts := (&jose.SignerOptions{}).WithType("sd-jwt")
	issuerSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: issuerKey}, issuerSignerOpts)
	if err != nil {
		panic(err)
	}

	exp := time.Now().Add(time.Hour * 999999)

	serialized, err := sdjwt.Signed(issuerSigner).Claims(
		jwt.Claims{
			Issuer:  "https://issuer.luikyv.com",
			Subject: "1234567890",
			Expiry:  jwt.NewNumericDate(exp),
		},
		map[string]any{
			"name":  sdjwt.SD("John Doe"),
			"email": sdjwt.SD("john.doe@example.com"),
			"phone": sdjwt.SD("+1234567890"),
			"address": map[string]any{
				"street": sdjwt.SD("123 Main St"),
				"zip":    sdjwt.SD("12345"),
				"city":   "Anytown",
				"state":  "CA",
			},
			"nationalities": []any{"US", sdjwt.SD("FR"), "DE"},
			"cnf": map[string]any{
				"jwk": jose.JSONWebKey{Key: holderKey.Public()},
			},
		},
	).Serialize()
	if err != nil {
		panic(err)
	}

	fmt.Printf("SD-JWT:\n%s\n\n", serialized)

	// ========================= Holder Verification =========================
	sdJWT, err := sdjwt.ParseSigned(serialized, []jose.SignatureAlgorithm{jose.PS256})
	if err != nil {
		panic(err)
	}

	var resolvedClaims map[string]any
	if err := sdJWT.Claims(issuerKey.Public(), &resolvedClaims); err != nil {
		panic(err)
	}

	resolvedJSON, err := json.MarshalIndent(resolvedClaims, "", "  ")
	if err != nil {
		panic(err)
	}
	fmt.Printf("Resolved claims:\n%s\n\n", string(resolvedJSON))

	// ========================= Holder Presentation =========================
	presentedDisclosures := sdJWT.DisclosuresByNames("name", "address", "street", "zip")
	for _, d := range sdJWT.Disclosures() {
		if d.ClaimName() == "" { // array elements
			presentedDisclosures = append(presentedDisclosures, d)
		}
	}

	presentation, err := sdJWT.Present(presentedDisclosures, &sdjwt.PresentOptions{
		KeyBinding: &sdjwt.KeyBindingOptions{
			Key:      jose.SigningKey{Algorithm: jose.RS256, Key: holderKey},
			Audience: "https://verifier.luikyv.com",
			Nonce:    "1234567890",
		},
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("SD-JWT presented by the holder:\n%s\n\n", presentation)

	// ========================= Verifier Verification =========================
	verifierSDJWT, err := sdjwt.ParseSigned(
		presentation,
		[]jose.SignatureAlgorithm{jose.PS256, jose.RS256},
	)
	if err != nil {
		panic(err)
	}

	var verifierResolvedClaims map[string]any
	var confirmation struct {
		Confirmation struct {
			JWK jose.JSONWebKey `json:"jwk"`
		} `json:"cnf"`
	}
	if err := verifierSDJWT.Claims(issuerKey.Public(), &verifierResolvedClaims, &confirmation); err != nil {
		panic(err)
	}

	if err := verifierSDJWT.VerifyKeyBinding(confirmation.Confirmation.JWK.Public().Key, sdjwt.KeyBindingVerifyOptions{
		Audience: "https://verifier.luikyv.com",
		Nonce:    "1234567890",
		MaxAge:   5 * time.Minute,
	}); err != nil {
		panic(err)
	}

	verifierJSON, err := json.MarshalIndent(verifierResolvedClaims, "", "  ")
	if err != nil {
		panic(err)
	}
	fmt.Printf("Verifier resolved claims:\n%s\n\n", string(verifierJSON))
}
