package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	HMACValid   = "valid"
	HMACInvalid = "invalid"
	HMACMissing = "missing"
)

// SignHMAC computes a lowercase hex HMAC-SHA256 signature with the "sha256=" prefix.
func SignHMAC(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMAC checks a webhook's HMAC-SHA256 header value against body using constant-time comparison.
// It accepts both "sha256=<hex>" and bare "<hex>" formats.
func VerifyHMAC(secret, headerValue string, body []byte) string {
	val := strings.TrimSpace(headerValue)
	if val == "" {
		return HMACMissing
	}

	if len(val) >= 7 && strings.EqualFold(val[:7], "sha256=") {
		val = val[7:]
	}

	got, err := hex.DecodeString(strings.TrimSpace(val))
	if err != nil {
		return HMACInvalid
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := mac.Sum(nil)

	if hmac.Equal(got, expected) {
		return HMACValid
	}
	return HMACInvalid
}
