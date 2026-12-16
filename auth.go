package httpclient

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Authentication mode constants
const (
	AuthModeNone   = "none"   // No authentication
	AuthModeSimple = "simple" // Simple API secret in header
	AuthModeHMAC   = "hmac"   // HMAC-SHA256 signature
	AuthModeGitHub = "github" // GitHub webhook-style HMAC-SHA256 signature

	// AuthModeStandardWebhooks signs requests per the Standard Webhooks spec
	// (https://www.standardwebhooks.com/): webhook-id, webhook-timestamp and
	// webhook-signature ("v1,<base64 HMAC-SHA256>"). The secret must be base64,
	// optionally prefixed with "whsec_".
	AuthModeStandardWebhooks = "standard-webhooks"
)

// Default header name constants
const (
	DefaultAPISecretHeader       = "X-API-Secret"        // Default header for simple mode
	DefaultSignatureHeader       = "X-Signature"         // Default signature header for HMAC mode
	DefaultTimestampHeader       = "X-Timestamp"         // Default timestamp header for HMAC mode
	DefaultNonceHeader           = "X-Nonce"             // Default nonce header for HMAC mode
	DefaultGitHubSignatureHeader = "X-Hub-Signature-256" // Default signature header for GitHub mode
	DefaultRequestIDHeader       = "X-Request-ID"        // Default request ID header for tracing
)

// Default verification option constants
const (
	DefaultVerifyMaxAge      = 5 * time.Minute  // Default maximum age for request timestamps
	DefaultVerifyMaxBodySize = 10 * 1024 * 1024 // Default maximum request body size (10MB)
)

// SecureString is a type that stores sensitive strings (secrets, API keys) and prevents
// accidental leakage through logging or debugging output. When printed using fmt.Printf,
// fmt.Println, or %v/%+v/%#v formatters, it displays "***REDACTED***" instead of the
// actual value.
type SecureString struct {
	value []byte
}

// NewSecureString creates a new SecureString from a string value
func NewSecureString(s string) SecureString {
	return SecureString{value: []byte(s)}
}

// String implements fmt.Stringer interface to prevent accidental secret leakage
func (s SecureString) String() string {
	return "***REDACTED***"
}

// GoString implements fmt.GoStringer interface for %#v formatting
func (s SecureString) GoString() string {
	return "***REDACTED***"
}

// Bytes returns the actual secret value as a byte slice for internal use
func (s SecureString) Bytes() []byte {
	return s.value
}

// IsEmpty returns true if the SecureString contains no data
func (s SecureString) IsEmpty() bool {
	return len(s.value) == 0
}

// AuthConfig holds authentication configuration
type AuthConfig struct {
	Mode            string       // "none", "simple", "hmac", "github" or "standard-webhooks"
	Secret          SecureString // Shared secret key (stored securely, redacted in logs)
	HeaderName      string       // Custom header name for simple mode (default: "X-API-Secret")
	SignatureHeader string       // Signature header name for HMAC mode (default: "X-Signature")
	TimestampHeader string       // Timestamp header name for HMAC mode (default: "X-Timestamp")
	NonceHeader     string       // Nonce header name for HMAC mode (default: "X-Nonce")
}

// VerifyOptions holds options for signature verification
type VerifyOptions struct {
	MaxAge      time.Duration // Maximum age of request timestamp (default: 5 minutes)
	MaxBodySize int64         // Maximum request body size in bytes (default: 10MB)
}

// VerifyOption is a function that configures VerifyOptions
type VerifyOption func(*VerifyOptions)

// defaultVerifyOptions returns default verification options
func defaultVerifyOptions() *VerifyOptions {
	return &VerifyOptions{
		MaxAge:      DefaultVerifyMaxAge,
		MaxBodySize: DefaultVerifyMaxBodySize,
	}
}

// applyVerifyOptions builds a VerifyOptions from the defaults and applies opts.
func applyVerifyOptions(opts ...VerifyOption) *VerifyOptions {
	options := defaultVerifyOptions()
	for _, opt := range opts {
		opt(options)
	}
	return options
}

// WithVerifyMaxAge sets the maximum age for request timestamps during verification
func WithVerifyMaxAge(d time.Duration) VerifyOption {
	return func(o *VerifyOptions) {
		if d <= 0 {
			// Ignore non-positive values to avoid disabling verification unintentionally.
			return
		}
		o.MaxAge = d
	}
}

// WithVerifyMaxBodySize sets the maximum request body size in bytes during verification
func WithVerifyMaxBodySize(size int64) VerifyOption {
	return func(o *VerifyOptions) {
		if size > 0 {
			o.MaxBodySize = size
		}
	}
}

// NewAuthConfig creates a new AuthConfig with defaults
func NewAuthConfig(mode, secret string) *AuthConfig {
	config := &AuthConfig{
		Mode:            mode,
		Secret:          NewSecureString(secret),
		HeaderName:      DefaultAPISecretHeader,
		SignatureHeader: DefaultSignatureHeader,
		TimestampHeader: DefaultTimestampHeader,
		NonceHeader:     DefaultNonceHeader,
	}

	// GitHub mode uses different default header
	if mode == AuthModeGitHub {
		config.SignatureHeader = DefaultGitHubSignatureHeader
	}

	return config
}

// addAuthHeaders adds authentication headers to the HTTP request based on configured mode.
// This is an internal method used by authRoundTripper. External users should use NewAuthClient() instead.
func (c *AuthConfig) addAuthHeaders(req *http.Request, body []byte) error {
	if c == nil || c.Mode == AuthModeNone || c.Mode == "" {
		return nil // No authentication
	}

	switch c.Mode {
	case AuthModeSimple:
		return c.addSimpleAuth(req)
	case AuthModeHMAC:
		return c.addHMACAuth(req, body)
	case AuthModeGitHub:
		return c.addGitHubAuth(req, body)
	case AuthModeStandardWebhooks:
		return c.addStandardWebhooksAuth(req, body)
	default:
		return fmt.Errorf("unsupported authentication mode: %s", c.Mode)
	}
}

// addSimpleAuth adds simple API secret header
func (c *AuthConfig) addSimpleAuth(req *http.Request) error {
	if c.Secret.IsEmpty() {
		return errors.New("secret is required for simple authentication")
	}

	req.Header.Set(headerOrDefault(c.HeaderName, DefaultAPISecretHeader), string(c.Secret.Bytes()))
	return nil
}

// addHMACAuth adds HMAC signature headers
func (c *AuthConfig) addHMACAuth(req *http.Request, body []byte) error {
	if c.Secret.IsEmpty() {
		return errors.New("secret is required for HMAC authentication")
	}

	// Generate timestamp and nonce
	timestamp := time.Now().Unix()
	nonce := uuid.New().String()

	// Calculate signature: HMAC-SHA256(secret, timestamp + method + path + query + body)
	signature := c.calculateHMACSignature(
		timestamp,
		req.Method,
		getFullPath(req),
		body,
	)

	// Set headers
	req.Header.Set(headerOrDefault(c.SignatureHeader, DefaultSignatureHeader), signature)
	req.Header.Set(
		headerOrDefault(c.TimestampHeader, DefaultTimestampHeader),
		strconv.FormatInt(timestamp, 10),
	)
	req.Header.Set(headerOrDefault(c.NonceHeader, DefaultNonceHeader), nonce)

	return nil
}

// addGitHubAuth adds GitHub-style authentication headers to the HTTP request.
// GitHub signature format: "sha256=" + HMAC-SHA256(secret, body)
func (c *AuthConfig) addGitHubAuth(req *http.Request, body []byte) error {
	if c.Secret.IsEmpty() {
		return errors.New("secret is required for GitHub mode authentication")
	}

	// Set single header
	req.Header.Set(
		headerOrDefault(c.SignatureHeader, DefaultGitHubSignatureHeader),
		c.calculateGitHubSignature(body),
	)

	return nil
}

// calculateGitHubSignature calculates a GitHub-style HMAC-SHA256 signature.
// Returns "sha256=" + hex(HMAC-SHA256(secret, body)).
func (c *AuthConfig) calculateGitHubSignature(body []byte) string {
	h := hmac.New(sha256.New, c.Secret.Bytes())
	_, _ = h.Write(body)
	return "sha256=" + hex.EncodeToString(h.Sum(nil))
}

// calculateHMACSignature calculates HMAC-SHA256 signature
func (c *AuthConfig) calculateHMACSignature(
	timestamp int64,
	method, path string,
	body []byte,
) string {
	// Calculate HMAC-SHA256: write each component directly to avoid
	// copying the entire body into an intermediate string via fmt.Sprintf.
	// hash.Hash.Write never returns an error, so we can safely ignore them.
	h := hmac.New(sha256.New, c.Secret.Bytes())
	_, _ = io.WriteString(h, strconv.FormatInt(timestamp, 10))
	_, _ = io.WriteString(h, method)
	_, _ = io.WriteString(h, path)
	_, _ = h.Write(body)

	return hex.EncodeToString(h.Sum(nil))
}

// readBodyWithLimit reads up to maxSize+1 bytes from r to detect over-limit bodies.
// Returns an error if the body exceeds maxSize or if reading fails.
// A non-positive maxSize disables the limit and reads the entire body.
func readBodyWithLimit(r io.Reader, maxSize int64) ([]byte, error) {
	if maxSize <= 0 {
		body, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("failed to read body: %w", err)
		}
		return body, nil
	}

	limit := maxSize
	if limit < math.MaxInt64 {
		limit++
	}
	body, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, fmt.Errorf("failed to read body: %w", err)
	}
	if int64(len(body)) > maxSize {
		return nil, fmt.Errorf("request body too large: exceeds maximum size of %d bytes", maxSize)
	}
	return body, nil
}

// headerOrDefault returns the configured header name if non-empty, otherwise the default.
func headerOrDefault(configured, defaultName string) string {
	if configured == "" {
		return defaultName
	}
	return configured
}

// readAndRestoreBody reads the request body up to maxSize, closes the original
// body to prevent resource leaks, then replaces req.Body with a new reader so
// subsequent handlers can read it again. Returns the body bytes.
func readAndRestoreBody(req *http.Request, maxSize int64) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return []byte{}, nil
	}

	originalBody := req.Body
	body, err := readBodyWithLimit(originalBody, maxSize)
	_ = originalBody.Close()
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// getFullPath returns the full request path including query parameters
func getFullPath(req *http.Request) string {
	path := req.URL.Path
	if req.URL.RawQuery != "" {
		return path + "?" + req.URL.RawQuery
	}
	return path
}

// Verify verifies the request based on the configured authentication mode.
// This is the unified verification method that automatically selects the appropriate
// verification logic based on AuthConfig.Mode.
//
// For AuthModeNone: No verification is performed, returns nil immediately.
// For AuthModeSimple: Verifies the API secret header matches the configured secret.
// For AuthModeHMAC: Verifies HMAC signature with timestamp validation and body size checks.
// For AuthModeGitHub: Verifies the X-Hub-Signature-256 body signature.
// For AuthModeStandardWebhooks: Verifies webhook-id/webhook-timestamp/webhook-signature
// per the Standard Webhooks spec, with timestamp validation and body size checks.
//
// Example:
//
//	// Create auth config
//	auth := NewAuthConfig(AuthModeSimple, "my-secret")
//
//	// Verify request in middleware
//	if err := auth.Verify(req); err != nil {
//	    http.Error(w, "Authentication failed", http.StatusUnauthorized)
//	    return
//	}
//
//	// For HMAC mode with custom options
//	auth := NewAuthConfig(AuthModeHMAC, "hmac-secret")
//	err := auth.Verify(req,
//	    WithVerifyMaxAge(10*time.Minute),
//	    WithVerifyMaxBodySize(5*1024*1024),
//	)
func (c *AuthConfig) Verify(req *http.Request, opts ...VerifyOption) error {
	if c == nil || c.Mode == AuthModeNone || c.Mode == "" {
		return nil // No authentication required
	}

	switch c.Mode {
	case AuthModeSimple:
		return c.verifySimpleAuth(req)
	case AuthModeHMAC:
		return c.verifyHMACSignature(req, opts...)
	case AuthModeGitHub:
		return c.verifyGitHubSignature(req, opts...)
	case AuthModeStandardWebhooks:
		return c.verifyStandardWebhooksSignature(req, opts...)
	default:
		return fmt.Errorf("unsupported authentication mode: %s", c.Mode)
	}
}

// verifySimpleAuth verifies simple API secret from request (for server-side validation).
// It checks that the secret in the configured header matches the expected secret.
// This is an internal method. External users should use Verify() instead.
func (c *AuthConfig) verifySimpleAuth(req *http.Request) error {
	if c.Secret.IsEmpty() {
		return errors.New("secret is required for simple authentication verification")
	}

	headerName := headerOrDefault(c.HeaderName, DefaultAPISecretHeader)

	secret := req.Header.Get(headerName)
	if secret == "" {
		return fmt.Errorf("missing authentication header: %s", headerName)
	}

	// Use constant-time comparison to prevent timing attacks
	if !hmac.Equal([]byte(secret), c.Secret.Bytes()) {
		return errors.New("authentication failed: invalid secret")
	}

	return nil
}

// verifyHMACSignature verifies HMAC signature from request (for server-side validation).
// Use WithVerifyMaxAge and WithVerifyMaxBodySize options to customize verification behavior.
// This is an internal method. External users should use Verify() instead.
func (c *AuthConfig) verifyHMACSignature(
	req *http.Request,
	opts ...VerifyOption,
) error {
	if c.Secret.IsEmpty() {
		return errors.New("secret is required for HMAC verification")
	}

	// Apply options
	options := applyVerifyOptions(opts...)

	// Get headers
	signature := req.Header.Get(headerOrDefault(c.SignatureHeader, DefaultSignatureHeader))
	timestampStr := req.Header.Get(headerOrDefault(c.TimestampHeader, DefaultTimestampHeader))

	if signature == "" || timestampStr == "" {
		return errors.New("missing authentication headers")
	}

	// Parse timestamp
	timestamp, err := strconv.ParseInt(timestampStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid timestamp: %w", err)
	}

	requestTime := time.Unix(timestamp, 0)
	now := time.Now()
	timeDiff := now.Sub(requestTime)

	// Reject if timestamp is too old
	if timeDiff > options.MaxAge {
		return errors.New("request timestamp expired")
	}

	// Reject if timestamp is too far in the future (clock skew attack prevention)
	if timeDiff < -options.MaxAge {
		return errors.New("request timestamp is too far in the future")
	}

	// Read body with size limit and restore for subsequent handlers
	body, err := readAndRestoreBody(req, options.MaxBodySize)
	if err != nil {
		return err
	}

	// Calculate expected signature (including query parameters)
	expectedSignature := c.calculateHMACSignature(
		timestamp,
		req.Method,
		getFullPath(req),
		body,
	)

	// Compare signatures
	if !hmac.Equal([]byte(signature), []byte(expectedSignature)) {
		return errors.New("signature verification failed")
	}

	return nil
}

// verifyGitHubSignature verifies GitHub-style HMAC-SHA256 signatures.
//
// GitHub signature format:
// - Header: X-Hub-Signature-256 (configurable via SignatureHeader)
// - Format: "sha256=<hex_digest>"
// - Signature: HMAC-SHA256(secret, body)
//
// Note: GitHub mode does NOT include timestamp validation, as GitHub
// does not provide timestamps in webhook requests. This means the signature
// alone cannot prevent replay attacks. Use HTTPS and webhook secret rotation
// to mitigate this risk.
func (c *AuthConfig) verifyGitHubSignature(
	req *http.Request,
	opts ...VerifyOption,
) error {
	if c.Secret.IsEmpty() {
		return errors.New("secret is required for GitHub mode verification")
	}

	// Apply verification options (primarily for MaxBodySize)
	options := applyVerifyOptions(opts...)

	// Get signature header
	signatureHeader := headerOrDefault(c.SignatureHeader, DefaultGitHubSignatureHeader)
	signature := req.Header.Get(signatureHeader)
	if signature == "" {
		return fmt.Errorf("missing %s header", signatureHeader)
	}

	// Validate signature format
	if !strings.HasPrefix(signature, "sha256=") {
		return fmt.Errorf(
			"invalid signature format: expected 'sha256=<hex>', got '%s'",
			signature,
		)
	}

	// Read body with size limit and restore for subsequent handlers
	body, err := readAndRestoreBody(req, options.MaxBodySize)
	if err != nil {
		return err
	}

	// Constant-time comparison to prevent timing attacks
	if !hmac.Equal([]byte(signature), []byte(c.calculateGitHubSignature(body))) {
		return errors.New("signature verification failed")
	}

	return nil
}
