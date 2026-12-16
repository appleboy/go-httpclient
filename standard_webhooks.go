package httpclient

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Standard Webhooks header names (https://www.standardwebhooks.com/).
const (
	StandardWebhooksIDHeader        = "webhook-id"        // Unique message identifier
	StandardWebhooksTimestampHeader = "webhook-timestamp" // Unix timestamp in seconds
	StandardWebhooksSignatureHeader = "webhook-signature" // Space-delimited "v1,<base64>" list
)

const (
	// standardWebhooksSecretPrefix is the optional prefix of Standard Webhooks secrets.
	standardWebhooksSecretPrefix = "whsec_"
	// standardWebhooksSignatureVersion is the symmetric (HMAC-SHA256) signature version.
	standardWebhooksSignatureVersion = "v1"
	// standardWebhooksIDPrefix is prepended to generated message IDs.
	standardWebhooksIDPrefix = "msg_"
)

// decodeStandardWebhooksSecret strips the optional "whsec_" prefix and
// base64-decodes the remainder, matching the official Standard Webhooks
// libraries so the same secret string works on both ends.
func decodeStandardWebhooksSecret(secret []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("secret is required for Standard Webhooks authentication")
	}
	encoded := strings.TrimPrefix(string(secret), standardWebhooksSecretPrefix)
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf(
			"invalid Standard Webhooks secret: expected base64 (optionally prefixed with %q): %w",
			standardWebhooksSecretPrefix, err,
		)
	}
	if len(key) == 0 {
		return nil, errors.New("invalid Standard Webhooks secret: decoded key is empty")
	}
	return key, nil
}

// calculateStandardWebhooksSignature returns
// base64(HMAC-SHA256(key, id + "." + timestamp + "." + body)) without the version prefix.
func calculateStandardWebhooksSignature(key []byte, id, timestamp string, body []byte) string {
	h := hmac.New(sha256.New, key)
	_, _ = io.WriteString(h, id)
	_, _ = io.WriteString(h, ".")
	_, _ = io.WriteString(h, timestamp)
	_, _ = io.WriteString(h, ".")
	_, _ = h.Write(body)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// addStandardWebhooksAuth signs the request per the Standard Webhooks spec.
// A webhook-id already present on the request is preserved (so callers can
// supply an idempotency key); otherwise a "msg_<uuid>" ID is generated.
func (c *AuthConfig) addStandardWebhooksAuth(req *http.Request, body []byte) error {
	key, err := decodeStandardWebhooksSecret(c.Secret.Bytes())
	if err != nil {
		return err
	}

	id := req.Header.Get(StandardWebhooksIDHeader)
	if id == "" {
		id = standardWebhooksIDPrefix + uuid.New().String()
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signature := calculateStandardWebhooksSignature(key, id, timestamp, body)

	req.Header.Set(StandardWebhooksIDHeader, id)
	req.Header.Set(StandardWebhooksTimestampHeader, timestamp)
	req.Header.Set(
		StandardWebhooksSignatureHeader,
		standardWebhooksSignatureVersion+","+signature,
	)
	return nil
}

// verifyStandardWebhooksSignature verifies a Standard Webhooks request.
//
// It requires the webhook-id, webhook-timestamp and webhook-signature headers,
// rejects timestamps older or further in the future than MaxAge (default 5m),
// and accepts the request if any "v1,<sig>" entry in the space-delimited
// signature list matches. Entries with other versions (e.g. "v1a") are ignored.
// The body is restored so subsequent handlers can read it.
//
// Deduplication by webhook-id is the caller's responsibility.
func (c *AuthConfig) verifyStandardWebhooksSignature(
	req *http.Request,
	opts ...VerifyOption,
) error {
	key, err := decodeStandardWebhooksSecret(c.Secret.Bytes())
	if err != nil {
		return err
	}

	options := applyVerifyOptions(opts...)

	id := req.Header.Get(StandardWebhooksIDHeader)
	timestampStr := req.Header.Get(StandardWebhooksTimestampHeader)
	signatures := req.Header.Get(StandardWebhooksSignatureHeader)
	if id == "" || timestampStr == "" || signatures == "" {
		return errors.New("missing required Standard Webhooks headers")
	}

	timestamp, err := strconv.ParseInt(timestampStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid timestamp: %w", err)
	}

	timeDiff := time.Since(time.Unix(timestamp, 0))
	if timeDiff > options.MaxAge {
		return errors.New("request timestamp expired")
	}
	if timeDiff < -options.MaxAge {
		return errors.New("request timestamp is too far in the future")
	}

	body, err := readAndRestoreBody(req, options.MaxBodySize)
	if err != nil {
		return err
	}

	expected := []byte(calculateStandardWebhooksSignature(key, id, timestampStr, body))
	for entry := range strings.FieldsSeq(signatures) {
		version, sig, ok := strings.Cut(entry, ",")
		if !ok || version != standardWebhooksSignatureVersion {
			continue
		}
		if hmac.Equal([]byte(sig), expected) {
			return nil
		}
	}

	return errors.New("signature verification failed")
}
