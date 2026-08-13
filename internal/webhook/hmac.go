package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// Verify checks GitHub's X-Hub-Signature-256 header against the request body.
//
// It fails closed on an empty secret: HMAC with an empty key is still a valid
// MAC, so without this check an unset WEBHOOK_SECRET would let anyone forge a
// signature and drive the scan pipeline.
func Verify(body []byte, header, secret string) bool {
	if secret == "" || header == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(header), []byte(expected))
}
