// SPDX-License-Identifier: MIT

// Package siwc implements ChatGPT subscription sign-in (SIWC) via OIDC PKCE S256,
// RS256 JWKS ID-token verification, AES-256-GCM token storage, refresh, and revocation.
package siwc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const ClockSkewSeconds = 300

// JWKSet represents an OIDC JSON Web Key Set.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK holds a minimal RSA public key entry from JWKS.
type JWK struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	N      string   `json:"n"`
	E      string   `json:"e"`
}

// IDTokenClaims represents verified identity claims from an OIDC id_token.
type IDTokenClaims struct {
	Iss   string
	Sub   string
	Azp   string
	Nonce string
	Email string
	Name  string
	Aud   []string
	Iat   int64
	Exp   int64
	Nbf   *int64
}

// VerifyIDToken verifies a compact RS256 JWT against jwks and checks OIDC claims.
func VerifyIDToken(token string, jwks JWKSet, issuer, clientID, expectedNonce string, now time.Time) (IDTokenClaims, error) {
	if token == "" || len(token) > 65536 {
		return IDTokenClaims{}, errors.New("invalid id_token format")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return IDTokenClaims{}, errors.New("invalid id_token segment count")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return IDTokenClaims{}, fmt.Errorf("invalid id_token header: %w", err)
	}
	var hdr struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return IDTokenClaims{}, fmt.Errorf("decode id_token header: %w", err)
	}
	if hdr.Alg != "RS256" || len(hdr.Crit) > 0 {
		return IDTokenClaims{}, fmt.Errorf("unsupported id_token header alg=%q", hdr.Alg)
	}

	pub, err := selectRSAKey(jwks, hdr.Kid)
	if err != nil {
		return IDTokenClaims{}, err
	}
	if pub.N.BitLen() < 2048 {
		return IDTokenClaims{}, errors.New("RSA verification key smaller than 2048 bits")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return IDTokenClaims{}, fmt.Errorf("invalid id_token signature encoding: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes); err != nil {
		return IDTokenClaims{}, fmt.Errorf("id_token signature verification failed: %w", err)
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return IDTokenClaims{}, fmt.Errorf("invalid id_token claims encoding: %w", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(claimBytes, &raw); err != nil {
		return IDTokenClaims{}, fmt.Errorf("decode id_token claims: %w", err)
	}

	claims := IDTokenClaims{
		Iss:   strClaim(raw["iss"]),
		Sub:   strClaim(raw["sub"]),
		Azp:   strClaim(raw["azp"]),
		Nonce: strClaim(raw["nonce"]),
		Email: strClaim(raw["email"]),
		Name:  strClaim(raw["name"]),
		Aud:   audClaim(raw["aud"]),
	}
	if claims.Iss != issuer {
		return IDTokenClaims{}, fmt.Errorf("id_token issuer mismatch: %q", claims.Iss)
	}
	if !contains(claims.Aud, clientID) {
		return IDTokenClaims{}, fmt.Errorf("id_token audience missing %q", clientID)
	}
	if (len(claims.Aud) > 1 || claims.Azp != "") && claims.Azp != clientID {
		return IDTokenClaims{}, fmt.Errorf("id_token azp mismatch: %q", claims.Azp)
	}
	if claims.Sub == "" {
		return IDTokenClaims{}, errors.New("id_token missing sub")
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return IDTokenClaims{}, errors.New("id_token nonce mismatch")
	}
	iat, okIat := intClaim(raw["iat"])
	exp, okExp := intClaim(raw["exp"])
	if !okIat || !okExp {
		return IDTokenClaims{}, errors.New("id_token missing iat/exp")
	}
	claims.Iat = iat
	claims.Exp = exp
	sec := now.UTC().Unix()
	if exp <= sec-ClockSkewSeconds || iat > sec+ClockSkewSeconds {
		return IDTokenClaims{}, errors.New("id_token expired or clock skew exceeds 5 minutes")
	}
	if nbf, okNbf := intClaim(raw["nbf"]); okNbf {
		claims.Nbf = &nbf
		if nbf > sec+ClockSkewSeconds {
			return IDTokenClaims{}, errors.New("id_token not yet valid")
		}
	}
	return claims, nil
}

func selectRSAKey(jwks JWKSet, kid string) (*rsa.PublicKey, error) {
	var eligible []JWK
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if len(k.KeyOps) > 0 && !contains(k.KeyOps, "verify") {
			continue
		}
		if kid == "" || k.Kid == kid {
			eligible = append(eligible, k)
		}
	}
	if (kid == "" && len(eligible) != 1) || len(eligible) == 0 {
		return nil, fmt.Errorf("no matching RSA JWK for kid=%q", kid)
	}
	chosen := eligible[0]
	nb, err := base64.RawURLEncoding.DecodeString(chosen.N)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(chosen.E)
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(nb)
	e := int(new(big.Int).SetBytes(eb).Int64())
	if n.Sign() <= 0 || e <= 1 {
		return nil, errors.New("invalid RSA JWK parameters")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func strClaim(v any) string {
	s, _ := v.(string)
	return s
}

func intClaim(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func audClaim(v any) []string {
	switch t := v.(type) {
	case string:
		if t != "" {
			return []string{t}
		}
	case []any:
		var out []string
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func contains(arr []string, target string) bool {
	for _, x := range arr {
		if x == target {
			return true
		}
	}
	return false
}
