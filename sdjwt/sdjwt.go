package sdjwt

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// sd is the concrete marker type for selective disclosure.
// It is unexported; callers use the SD() constructor.
type sd struct{ val any }

// SD marks a value for selective disclosure.
// When used as a map value, the map key becomes the disclosure claim name.
// When used inside a []any, it becomes an array-element disclosure (no claim name).
func SD(v any) sd { return sd{val: v} }

// Disclosure represents a single SD-JWT disclosure.
type Disclosure struct {
	salt      string
	claimName string // empty for array-element disclosures
	value     any
	encoded   string // cached base64url encoding
}

func (d Disclosure) Salt() string      { return d.salt }
func (d Disclosure) ClaimName() string { return d.claimName }
func (d Disclosure) Value() any        { return d.value }

// Encode returns the base64url-encoded JSON array representation of the disclosure.
func (d Disclosure) Encode() string {
	if d.encoded != "" {
		return d.encoded
	}

	arr := []any{d.salt}
	if d.claimName != "" {
		arr = append(arr, d.claimName)
	}
	arr = append(arr, d.value)

	b, _ := json.Marshal(arr)
	d.encoded = base64.RawURLEncoding.EncodeToString(b)
	return d.encoded
}

// Digest returns the base64url-encoded hash of the disclosure's encoding.
func (d Disclosure) Digest(h hash.Hash) (string, error) {
	defer h.Reset()
	if _, err := h.Write([]byte(d.Encode())); err != nil {
		return "", fmt.Errorf("failed to write to disclosure hash: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// SDJWT is a parsed SD-JWT.
type SDJWT struct {
	issuerJWT   string
	issuerToken *jwt.JSONWebToken
	disclosures []Disclosure
	kbJWT       *jwt.JSONWebToken
	hasher      hash.Hash
	digestMap   map[string]Disclosure
}

func (t *SDJWT) IssuerJWT() *jwt.JSONWebToken     { return t.issuerToken }
func (t *SDJWT) Disclosures() []Disclosure        { return t.disclosures }
func (t *SDJWT) KeyBindingJWT() *jwt.JSONWebToken { return t.kbJWT }

// Hash returns the base64url-encoded hash of the SD-JWT presentation that will
// be sent to the verifier, suitable for use as the sd_hash claim in a Key
// Binding JWT. Per spec §4.3.1, the hash input MUST be the concatenation of
// the issuer-signed JWT, each selected disclosure (each followed by "~"), and
// a trailing "~": <issuerJWT>~<d1>~...~<dN>~
func (t *SDJWT) Hash(disclosures []Disclosure) (string, error) {
	defer t.hasher.Reset()
	input := t.issuerJWT + "~"
	for _, d := range disclosures {
		input += d.Encode() + "~"
	}
	if _, err := t.hasher.Write([]byte(input)); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t.hasher.Sum(nil)), nil
}

// DisclosureByName returns the first disclosure with the given claim name, or false.
func (t *SDJWT) DisclosureByName(name string) (Disclosure, bool) {
	for _, d := range t.disclosures {
		if d.claimName == name {
			return d, true
		}
	}
	return Disclosure{}, false
}

// DisclosuresByNames returns disclosures matching the given claim names (in order).
func (t *SDJWT) DisclosuresByNames(names ...string) []Disclosure {
	result := make([]Disclosure, 0, len(names))
	for _, name := range names {
		if d, ok := t.DisclosureByName(name); ok {
			result = append(result, d)
		}
	}
	return result
}

// PresentOptions configures a presentation.
type PresentOptions struct {
	// KeyBinding appends a Key Binding JWT to the presentation. If nil, the
	// presentation has no Key Binding JWT.
	KeyBinding *KeyBindingOptions
}

// KeyBindingOptions configures the Key Binding JWT of a presentation.
type KeyBindingOptions struct {
	// Key is the holder key, the one the SD-JWT is bound to. Required.
	Key jose.SigningKey
	// Audience identifies the verifier. Required.
	Audience string
	// Nonce is the value the verifier sent, so the presentation can't be
	// replayed. Required.
	Nonce string
	// IssuedAt defaults to the current time.
	IssuedAt time.Time
}

// Present serializes the SD-JWT for presentation with the given subset of
// disclosures. Without key binding, the presentation is
// <issuerJWT>~<d1>~...~<dN>~. With it, the Key Binding JWT is signed with
// typ "kb+jwt" and an sd_hash over the presented disclosures, and appended:
// <issuerJWT>~<d1>~...~<dN>~<kbJWT>.
func (t *SDJWT) Present(disclosures []Disclosure, opts *PresentOptions) (string, error) {
	s := t.issuerJWT + "~"
	for _, d := range disclosures {
		s += d.Encode() + "~"
	}
	if opts == nil || opts.KeyBinding == nil {
		return s, nil
	}

	kb := opts.KeyBinding
	if kb.Key.Key == nil || kb.Audience == "" || kb.Nonce == "" {
		return "", errors.New("key binding requires a key, an audience and a nonce")
	}
	iat := kb.IssuedAt
	if iat.IsZero() {
		iat = time.Now()
	}

	sdHash, err := t.Hash(disclosures)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(kb.Key, (&jose.SignerOptions{}).WithType("kb+jwt"))
	if err != nil {
		return "", fmt.Errorf("failed to create key binding JWT signer: %w", err)
	}
	kbJWT, err := jwt.Signed(signer).Claims(map[string]any{
		"iat":     iat.Unix(),
		"aud":     kb.Audience,
		"nonce":   kb.Nonce,
		"sd_hash": sdHash,
	}).Serialize()
	if err != nil {
		return "", fmt.Errorf("failed to sign key binding JWT: %w", err)
	}
	return s + kbJWT, nil
}

// KeyBindingVerifyOptions configures the verification of a Key Binding JWT.
type KeyBindingVerifyOptions struct {
	// Audience is the verifier's identifier. Required.
	Audience string
	// Nonce is the value the verifier sent to the holder. Required.
	Nonce string
	// MaxAge limits how long ago the Key Binding JWT may have been issued. Zero
	// skips the check.
	MaxAge time.Duration
	// Leeway allows for clock skew when checking iat.
	Leeway time.Duration
}

// VerifyKeyBinding verifies the Key Binding JWT of a presentation with the
// holder's public key, and checks it was issued for the expected verifier and
// nonce, over exactly the disclosures presented. How the holder key is found
// (e.g. the "cnf" claim in SD-JWT VC) is up to the application.
func (t *SDJWT) VerifyKeyBinding(key any, opts KeyBindingVerifyOptions) error {
	if t.kbJWT == nil {
		return errors.New("the presentation has no key binding JWT")
	}
	if opts.Audience == "" || opts.Nonce == "" {
		return errors.New("verifying key binding requires an audience and a nonce")
	}

	var claims jwt.Claims
	var kbClaims struct {
		Nonce  string `json:"nonce"`
		SDHash string `json:"sd_hash"`
	}
	if err := t.kbJWT.Claims(key, &claims, &kbClaims); err != nil {
		return fmt.Errorf("failed to verify key binding JWT: %w", err)
	}

	if claims.IssuedAt == nil {
		return errors.New("key binding JWT must have an iat claim")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{AnyAudience: jwt.Audience{opts.Audience}}, opts.Leeway); err != nil {
		return fmt.Errorf("invalid key binding JWT: %w", err)
	}
	if opts.MaxAge > 0 && time.Since(claims.IssuedAt.Time()) > opts.MaxAge+opts.Leeway {
		return errors.New("key binding JWT is too old")
	}
	if kbClaims.Nonce != opts.Nonce {
		return errors.New("key binding JWT nonce does not match")
	}

	sdHash, err := t.Hash(t.disclosures)
	if err != nil {
		return err
	}
	if kbClaims.SDHash != sdHash {
		return errors.New("key binding JWT sd_hash does not match the presentation")
	}
	return nil
}

// Claims verifies the issuer JWT signature with key, resolves all present disclosures,
// and unmarshals the resulting claims into each dest.
func (t *SDJWT) Claims(key any, dests ...any) error {
	raw := map[string]any{}
	if err := t.issuerToken.Claims(key, &raw); err != nil {
		return err
	}
	return t.resolveTo(raw, dests...)
}

// UnsafeClaims resolves disclosures without verifying the issuer JWT signature.
func (t *SDJWT) UnsafeClaims(dests ...any) error {
	raw := map[string]any{}
	if err := t.issuerToken.UnsafeClaimsWithoutVerification(&raw); err != nil {
		return err
	}
	return t.resolveTo(raw, dests...)
}

func (t *SDJWT) resolveTo(raw map[string]any, dests ...any) error {
	resolved, err := t.resolveMap(raw, make(map[string]struct{}))
	if err != nil {
		return err
	}

	b, err := json.Marshal(resolved)
	if err != nil {
		return err
	}

	for _, dest := range dests {
		if err := json.Unmarshal(b, dest); err != nil {
			return err
		}
	}
	return nil
}

func (t *SDJWT) resolveMap(m map[string]any, seen map[string]struct{}) (map[string]any, error) {
	result := make(map[string]any, len(m))

	for k, v := range m {
		if k == "_sd" || k == "_sd_alg" {
			continue
		}
		resolved, err := t.resolveValue(v, seen)
		if err != nil {
			return nil, err
		}
		result[k] = resolved
	}

	sdRaw, ok := m["_sd"]
	if !ok {
		return result, nil
	}
	digests, ok := sdRaw.([]any)
	if !ok {
		return nil, errors.New("_sd must be an array")
	}

	for _, item := range digests {
		digest, ok := item.(string)
		if !ok {
			return nil, errors.New("_sd element must be a string")
		}
		if _, dup := seen[digest]; dup {
			return nil, fmt.Errorf("disclosure digest used more than once: %s", digest)
		}
		seen[digest] = struct{}{}

		d, found := t.digestMap[digest]
		if !found {
			// Digest not matched by any provided disclosure, skip (undisclosed).
			continue
		}
		if _, exists := result[d.claimName]; exists {
			return nil, fmt.Errorf("claim %q already present", d.claimName)
		}

		// Recursively resolve nested _sd inside a disclosed map value.
		switch dv := d.value.(type) {
		case map[string]any:
			nested, err := t.resolveMap(dv, seen)
			if err != nil {
				return nil, err
			}
			result[d.claimName] = nested
		default:
			result[d.claimName] = d.value
		}
	}

	return result, nil
}

func (t *SDJWT) resolveValue(v any, seen map[string]struct{}) (any, error) {
	switch sv := v.(type) {
	case map[string]any:
		return t.resolveMap(sv, seen)
	case []any:
		return t.resolveArray(sv, seen)
	default:
		return v, nil
	}
}

func (t *SDJWT) resolveArray(arr []any, seen map[string]struct{}) ([]any, error) {
	result := make([]any, 0, len(arr))
	for _, item := range arr {
		if m, isMap := item.(map[string]any); isMap {
			if digest, exists := m["..."]; exists && len(m) == 1 {
				digestStr, ok := digest.(string)
				if !ok {
					return nil, errors.New("array element disclosure digest must be a string")
				}
				if _, dup := seen[digestStr]; dup {
					return nil, fmt.Errorf("disclosure digest used more than once: %s", digestStr)
				}
				seen[digestStr] = struct{}{}

				d, found := t.digestMap[digestStr]
				if !found {
					continue // undisclosed element — omit
				}
				result = append(result, d.value)
				continue
			}
			// Regular map, not a disclosure wrapper.
			resolved, err := t.resolveMap(m, seen)
			if err != nil {
				return nil, err
			}
			result = append(result, resolved)
			continue
		}
		if nested, isArr := item.([]any); isArr {
			resolved, err := t.resolveArray(nested, seen)
			if err != nil {
				return nil, err
			}
			result = append(result, resolved)
			continue
		}
		result = append(result, item)
	}
	return result, nil
}

type Builder interface {
	Claims(claims ...any) Builder
	Hash(h hash.Hash) Builder
	SaltFunc(fn func() (string, error)) Builder
	Decoys(n int) Builder
	Serialize() (string, error)
	Token() (*SDJWT, error)
}

type builder struct {
	sig      jose.Signer
	claims   []any
	hash     hash.Hash
	saltFunc func() (string, error)
	decoys   int
}

// Signed creates a new Builder that signs with sig.
func Signed(sig jose.Signer) Builder {
	return &builder{
		sig:      sig,
		hash:     sha256.New(),
		saltFunc: defaultSalt,
	}
}

// Claims appends one or more claims sources to the builder.
func (b *builder) Claims(claims ...any) Builder {
	b.claims = append(b.claims, claims...)
	return b
}

// Hash sets the hash algorithm used for disclosure digests.
func (b *builder) Hash(h hash.Hash) Builder {
	b.hash = h
	return b
}

// SaltFunc overrides the default random salt generator.
func (b *builder) SaltFunc(fn func() (string, error)) Builder {
	b.saltFunc = fn
	return b
}

// Decoys adds n random decoy digests to the top-level _sd array.
func (b *builder) Decoys(n int) Builder {
	b.decoys = n
	return b
}

// Serialize builds the SD-JWT and returns its serialized form.
// Disclosures are encoded within the returned string (tilde-separated).
func (b *builder) Serialize() (string, error) {
	jwtBuilder, disclosures, err := b.build()
	if err != nil {
		return "", err
	}
	issuerJWT, err := jwtBuilder.Serialize()
	if err != nil {
		return "", err
	}
	s := issuerJWT + "~"
	for _, d := range disclosures {
		s += d.Encode() + "~"
	}
	return s, nil
}

// Token builds the SD-JWT and returns a parsed *SDJWT.
// Disclosures are accessible via sdJWT.Disclosures().
func (b *builder) Token() (*SDJWT, error) {
	jwtBuilder, disclosures, err := b.build()
	if err != nil {
		return nil, err
	}

	issuerToken, err := jwtBuilder.Token()
	if err != nil {
		return nil, err
	}

	issuerJWT, err := jwtBuilder.Serialize()
	if err != nil {
		return nil, err
	}

	digestMap := make(map[string]Disclosure, len(disclosures))
	for _, d := range disclosures {
		digest, err := d.Digest(b.hash)
		if err != nil {
			return nil, err
		}
		digestMap[digest] = d
	}

	return &SDJWT{
		issuerJWT:   issuerJWT,
		issuerToken: issuerToken,
		disclosures: disclosures,
		hasher:      b.hash,
		digestMap:   digestMap,
	}, nil
}

func (b *builder) build() (jwt.Builder, []Disclosure, error) {
	merged := map[string]any{}
	var allDisclosures []Disclosure

	for _, c := range b.claims {
		switch cv := c.(type) {
		case map[string]any:
			transformed, disclosures, err := b.transformMap(cv)
			if err != nil {
				return nil, nil, err
			}
			allDisclosures = append(allDisclosures, disclosures...)
			mergeInto(merged, transformed)
		default:
			data, err := json.Marshal(c)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to marshal claims: %w", err)
			}
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil {
				return nil, nil, fmt.Errorf("failed to unmarshal claims to map: %w", err)
			}
			mergeInto(merged, m)
		}
	}

	if len(allDisclosures) > 0 {
		switch b.hash.Size() {
		case 48:
			merged["_sd_alg"] = "sha-384"
		case 64:
			merged["_sd_alg"] = "sha-512"
		default:
			merged["_sd_alg"] = "sha-256"
		}
	}

	if b.decoys > 0 {
		sdArr, _ := merged["_sd"].([]any)
		for i := 0; i < b.decoys; i++ {
			salt, err := b.saltFunc()
			if err != nil {
				return nil, nil, err
			}
			_, _ = b.hash.Write([]byte(salt))
			sdArr = append(sdArr, base64.RawURLEncoding.EncodeToString(b.hash.Sum(nil)))
			b.hash.Reset()
		}
		merged["_sd"] = sdArr
	}

	return jwt.Signed(b.sig).Claims(merged), allDisclosures, nil
}

// mergeInto merges src into dst, combining _sd arrays.
func mergeInto(dst, src map[string]any) {
	for k, v := range src {
		if k == "_sd" {
			if existing, ok := dst["_sd"]; ok {
				dst["_sd"] = append(existing.([]any), v.([]any)...)
				continue
			}
		}
		dst[k] = v
	}
}

// transformMap recursively walks m, replaces SD() entries with _sd digests,
// and returns the transformed map together with all generated disclosures.
func (b *builder) transformMap(m map[string]any) (map[string]any, []Disclosure, error) {
	result := make(map[string]any, len(m))
	var disclosures []Disclosure
	var sdDigests []any

	for k, v := range m {
		switch sv := v.(type) {
		case sd:
			salt, err := b.saltFunc()
			if err != nil {
				return nil, nil, err
			}
			innerValue, innerDisclosures, err := b.transformValue(sv.val)
			if err != nil {
				return nil, nil, err
			}
			disclosures = append(disclosures, innerDisclosures...)

			d := Disclosure{salt: salt, claimName: k, value: innerValue}
			disclosures = append(disclosures, d)

			digest, err := d.Digest(b.hash)
			if err != nil {
				return nil, nil, err
			}
			sdDigests = append(sdDigests, digest)

		default:
			transformed, innerDisclosures, err := b.transformValue(v)
			if err != nil {
				return nil, nil, err
			}
			disclosures = append(disclosures, innerDisclosures...)
			result[k] = transformed
		}
	}

	if len(sdDigests) > 0 {
		result["_sd"] = sdDigests
	}
	return result, disclosures, nil
}

// transformValue recursively transforms a single value.
func (b *builder) transformValue(v any) (any, []Disclosure, error) {
	switch sv := v.(type) {
	case map[string]any:
		return b.transformMap(sv)
	case []any:
		return b.transformArray(sv)
	case sd:
		return b.transformValue(sv.val)
	default:
		return v, nil, nil
	}
}

// transformArray walks arr, wrapping SD elements as {"...": digest}.
func (b *builder) transformArray(arr []any) ([]any, []Disclosure, error) {
	result := make([]any, 0, len(arr))
	var disclosures []Disclosure

	for _, item := range arr {
		switch sv := item.(type) {
		case sd:
			salt, err := b.saltFunc()
			if err != nil {
				return nil, nil, err
			}
			innerValue, innerDisclosures, err := b.transformValue(sv.val)
			if err != nil {
				return nil, nil, err
			}
			disclosures = append(disclosures, innerDisclosures...)

			d := Disclosure{salt: salt, value: innerValue}
			disclosures = append(disclosures, d)

			digest, err := d.Digest(b.hash)
			if err != nil {
				return nil, nil, err
			}
			result = append(result, map[string]any{"...": digest})

		default:
			transformed, innerDisclosures, err := b.transformValue(item)
			if err != nil {
				return nil, nil, err
			}
			disclosures = append(disclosures, innerDisclosures...)
			result = append(result, transformed)
		}
	}

	return result, disclosures, nil
}

// ParseSigned parses a serialized SD-JWT (issuer JWT or presentation).
// The key binding JWT, if present, is parsed using the same sigAlgs.
//
// The issuer JWT "typ" header isn't checked, since each application defines
// its own (e.g. "dc+sd-jwt" for SD-JWT VC). Callers should check it through
// [SDJWT.IssuerJWT].
func ParseSigned(s string, algs []jose.SignatureAlgorithm) (*SDJWT, error) {
	if !strings.Contains(s, "~") {
		return nil, errors.New("invalid SD-JWT: missing tilde separator")
	}

	parts := strings.Split(s, "~")
	issuerJWT := parts[0]

	issuerToken, err := jwt.ParseSigned(issuerJWT, algs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse issuer JWT: %w", err)
	}

	var rawClaims struct {
		SDAlg string `json:"_sd_alg"`
	}
	if err := issuerToken.UnsafeClaimsWithoutVerification(&rawClaims); err != nil {
		return nil, fmt.Errorf("failed to read issuer JWT claims: %w", err)
	}

	var h hash.Hash
	switch rawClaims.SDAlg {
	case "sha-384":
		h = sha512.New384()
	case "sha-512":
		h = sha512.New()
	default:
		h = sha256.New()
	}

	sdJWT := &SDJWT{
		issuerJWT:   issuerJWT,
		issuerToken: issuerToken,
		hasher:      h,
		digestMap:   make(map[string]Disclosure),
	}

	// parts[1 : len-1] are the disclosures; the final part is the optional KB-JWT.
	for _, encodedDisclosure := range parts[1 : len(parts)-1] {
		if encodedDisclosure == "" {
			continue
		}

		raw, err := base64.RawURLEncoding.DecodeString(encodedDisclosure)
		if err != nil {
			return nil, fmt.Errorf("failed to decode disclosure: %w", err)
		}
		var arr []any
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, fmt.Errorf("failed to unmarshal disclosure: %w", err)
		}

		var d Disclosure
		switch len(arr) {
		case 2:
			salt, ok := arr[0].(string)
			if !ok {
				return nil, errors.New("invalid disclosure: salt must be a string")
			}
			d = Disclosure{salt: salt, value: arr[1], encoded: encodedDisclosure}
		case 3:
			salt, ok := arr[0].(string)
			if !ok {
				return nil, errors.New("invalid disclosure: salt must be a string")
			}
			claimName, ok := arr[1].(string)
			if !ok {
				return nil, errors.New("invalid disclosure: claim name must be a string")
			}
			d = Disclosure{salt: salt, claimName: claimName, value: arr[2], encoded: encodedDisclosure}
		default:
			return nil, fmt.Errorf("invalid disclosure: expected 2 or 3 elements, got %d", len(arr))
		}

		sdJWT.disclosures = append(sdJWT.disclosures, d)
		digest, err := d.Digest(h)
		if err != nil {
			return nil, err
		}
		sdJWT.digestMap[digest] = d
	}

	if last := parts[len(parts)-1]; last != "" {
		kbJWT, err := jwt.ParseSigned(last, algs)
		if err != nil {
			return nil, fmt.Errorf("failed to parse key binding JWT: %w", err)
		}

		if typeHeader, ok := kbJWT.Headers[0].ExtraHeaders["typ"]; !ok || typeHeader != "kb+jwt" {
			return nil, errors.New("key binding JWT must have typ header set to 'kb+jwt'")
		}
		sdJWT.kbJWT = kbJWT
	}

	return sdJWT, nil
}

func defaultSalt() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
