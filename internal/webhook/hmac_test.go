package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sign(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifyAcceptsValidSignature(t *testing.T) {
	body := []byte(`{"action":"opened"}`)
	if !Verify(body, sign(body, "s3cret"), "s3cret") {
		t.Fatal("valid signature was rejected")
	}
}

func TestVerifyRejectsWrongSecretAndTamperedBody(t *testing.T) {
	body := []byte(`{"action":"opened"}`)
	if Verify(body, sign(body, "other"), "s3cret") {
		t.Error("signature from a different secret was accepted")
	}
	if Verify([]byte(`{"action":"closed"}`), sign(body, "s3cret"), "s3cret") {
		t.Error("signature over different body was accepted")
	}
}

// The important one: with no configured secret, HMAC over an empty key is
// still a valid MAC that any caller can compute. Verify must fail closed so an
// unset WEBHOOK_SECRET can't be used to drive the scan pipeline.
func TestVerifyFailsClosedOnEmptySecret(t *testing.T) {
	body := []byte(`{"action":"opened"}`)
	forged := sign(body, "") // what an attacker would send
	if Verify(body, forged, "") {
		t.Fatal("empty secret accepted a forged signature — must fail closed")
	}
}

func TestVerifyRejectsMissingHeader(t *testing.T) {
	if Verify([]byte("{}"), "", "s3cret") {
		t.Error("empty signature header was accepted")
	}
}
