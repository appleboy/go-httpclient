package httpclient

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
)

const (
	// maxCertSize defines the maximum allowed size for a TLS certificate file.
	// This prevents memory exhaustion attacks when downloading certificates from URLs.
	// A typical certificate is 1-2KB; 1MB provides ample room for certificate chains.
	maxCertSize = 1 * 1024 * 1024 // 1MB
)

// TLS configuration constants.
const (
	// defaultTLSMinVersion sets TLS 1.2 as the default minimum version for backwards compatibility.
	// Users can opt into TLS 1.3 using WithMinTLSVersion(tls.VersionTLS13) for enhanced security.
	// TLS 1.3 provides stronger security with improved cipher suites, forward secrecy,
	// faster handshakes, and removal of vulnerable algorithms from TLS 1.2.
	defaultTLSMinVersion uint16 = tls.VersionTLS12
)

// authRoundTripper implements http.RoundTripper with automatic authentication.
type authRoundTripper struct {
	config          *AuthConfig
	transport       http.RoundTripper
	maxBodySize     int64
	skipAuthFunc    func(*http.Request) bool
	requestIDFunc   func() string
	requestIDHeader string
}

// RoundTrip executes a single HTTP transaction with automatic authentication.
// It reads the request body, adds authentication headers, restores the body,
// and forwards the request to the underlying transport.
func (t *authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Resolve transport once (used in both skip-auth and normal paths)
	transport := t.transport
	if transport == nil {
		transport = http.DefaultTransport
	}

	// Add request ID header if configured (before skip check to track all requests)
	if t.requestIDFunc != nil {
		headerName := t.requestIDHeader
		if headerName == "" {
			headerName = DefaultRequestIDHeader
		}
		// Only add if not already present (preserve user-provided IDs)
		if req.Header.Get(headerName) == "" {
			req.Header.Set(headerName, t.requestIDFunc())
		}
	}

	// Check if authentication should be skipped for this request
	if t.skipAuthFunc != nil && t.skipAuthFunc(req) {
		return transport.RoundTrip(req)
	}

	// Read the body (respecting the configured size limit; maxBodySize <= 0
	// disables the limit) and restore it for the downstream transport. A nil or
	// empty body yields an empty slice, which the auth modes handle correctly.
	bodyBytes, err := readAndRestoreBody(req, t.maxBodySize)
	if err != nil {
		return nil, fmt.Errorf("failed to read request body: %w", err)
	}

	// Add authentication headers using existing logic
	if err := t.config.addAuthHeaders(req, bodyBytes); err != nil {
		return nil, fmt.Errorf("failed to add auth headers: %w", err)
	}

	return transport.RoundTrip(req)
}

// NewAuthClient creates an HTTP client with automatic authentication.
//
// The client automatically adds authentication headers to all requests
// based on the specified mode (none, simple, HMAC, GitHub or Standard Webhooks).
//
// Parameters:
//   - mode: Authentication mode (AuthModeNone, AuthModeSimple, AuthModeHMAC,
//     AuthModeGitHub, AuthModeStandardWebhooks)
//   - secret: Shared secret key for authentication
//   - opts: Optional configuration (timeout, custom headers, etc.)
//
// Returns an error if any option fails (e.g., certificate file not found,
// invalid mTLS certificate pair, or failed to download certificate from URL),
// or if mode is AuthModeStandardWebhooks and the secret is not valid base64.
//
// Example (minimal):
//
//	client, err := httpclient.NewAuthClient(httpclient.AuthModeHMAC, "secret")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	resp, err := client.Get("https://api.example.com/data")
//
// Example (with options):
//
//	client, err := httpclient.NewAuthClient(
//	    httpclient.AuthModeHMAC,
//	    "secret",
//	    httpclient.WithTimeout(10*time.Second),
//	    httpclient.WithMaxBodySize(5*1024*1024),
//	    httpclient.WithSkipAuthFunc(func(req *http.Request) bool {
//	        return strings.HasPrefix(req.URL.Path, "/health")
//	    }),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// Example (with custom TLS certificate):
//
//	ctx := context.Background()
//	client, err := httpclient.NewAuthClient(
//	    httpclient.AuthModeHMAC,
//	    "secret",
//	    httpclient.WithTLSCertFromFile("/etc/ssl/certs/company-ca.crt"),
//	    httpclient.WithTLSCertFromURL(ctx, "https://ca.example.com/cert.pem"),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// Example (skip TLS verification for testing):
//
//	client, err := httpclient.NewAuthClient(
//	    httpclient.AuthModeHMAC,
//	    "secret",
//	    httpclient.WithInsecureSkipVerify(true),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// Example (with mTLS):
//
//	client, err := httpclient.NewAuthClient(
//	    httpclient.AuthModeHMAC,
//	    "secret",
//	    httpclient.WithMTLSFromFile("/path/to/client.crt", "/path/to/client.key"),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// Note: This implementation reads the entire request body into memory
// for signature calculation. For large file uploads (>10MB), consider
// using AddAuthHeaders directly with streaming.
func NewAuthClient(mode, secret string, opts ...ClientOption) (*http.Client, error) {
	// Apply default configuration
	options := defaultClientOptions()

	// Apply user-provided options
	for _, opt := range opts {
		opt(options)
	}

	// Check for errors from options - return all accumulated errors
	if len(options.errors) > 0 {
		return nil, errors.Join(options.errors...)
	}

	// Detect conflicts between TLS options and non-Transport RoundTrippers
	if options.hasTLSOptions() && options.isNonTransportRoundTripper() {
		return nil, errors.New(
			"TLS options (WithTLSCert*, WithMTLS*, WithInsecureSkipVerify) cannot be combined " +
				"with non-Transport RoundTrippers provided via WithTransport(). " +
				"Please configure TLS settings in your custom *http.Transport instead. " +
				"Example:\n" +
				"    transport := &http.Transport{\n" +
				"        TLSClientConfig: &tls.Config{\n" +
				"            RootCAs: yourCertPool,\n" +
				"        },\n" +
				"    }\n" +
				"    client := NewAuthClient(mode, secret, WithTransport(transport))",
		)
	}

	// Configure TLS if custom certificates, mTLS, custom TLS version, or insecureSkipVerify are provided
	transport := options.transport
	minTLSVersion := options.minTLSVersion
	if minTLSVersion == 0 {
		minTLSVersion = defaultTLSMinVersion
	}
	if options.hasTLSOptions() {
		var err error
		transport, err = buildTLSTransport(
			options.transport,
			options.tlsCerts,
			options.clientCertPEM,
			options.clientKeyPEM,
			minTLSVersion,
			options.insecureSkipVerify,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to configure TLS transport: %w", err)
		}
	}

	// Validate the Standard Webhooks secret up front so a malformed secret
	// fails at construction time instead of on every request.
	if mode == AuthModeStandardWebhooks {
		if _, err := decodeStandardWebhooksSecret([]byte(secret)); err != nil {
			return nil, err
		}
	}

	// Create AuthConfig (internal use)
	config := NewAuthConfig(mode, secret)
	config.HeaderName = options.headerName
	config.TimestampHeader = options.timestampHeader
	config.NonceHeader = options.nonceHeader

	// Override signature header only when a custom (non-default) header
	// was provided via WithHMACHeaders; otherwise keep the mode-appropriate
	// default that NewAuthConfig already applied (e.g. GitHub mode default).
	if options.signatureHeader != "" && options.signatureHeader != DefaultSignatureHeader {
		config.SignatureHeader = options.signatureHeader
	}

	// Create authRoundTripper
	authTransport := &authRoundTripper{
		config:          config,
		transport:       transport,
		maxBodySize:     options.maxBodySize,
		skipAuthFunc:    options.skipAuthFunc,
		requestIDFunc:   options.requestIDFunc,
		requestIDHeader: options.requestIDHeader,
	}

	// Create and return http.Client
	return &http.Client{
		Transport: authTransport,
		Timeout:   options.timeout,
	}, nil
}

// NewClient creates a standard HTTP client without authentication.
//
// This is a convenience wrapper around NewAuthClient with AuthModeNone.
// Use this when you need a plain HTTP client with optional custom configuration
// like timeout, TLS certificates, or request ID tracking, but don't need authentication.
//
// Parameters:
//   - opts: Optional configuration (timeout, TLS certs, request ID, etc.)
//
// Returns an error if any option fails (e.g., certificate file not found).
//
// Example (basic):
//
//	client, err := httpclient.NewClient()
//	if err != nil {
//	    log.Fatal(err)
//	}
//	resp, err := client.Get("https://api.example.com/public")
//
// Example (with options):
//
//	client, err := httpclient.NewClient(
//	    httpclient.WithTimeout(10*time.Second),
//	    httpclient.WithMaxBodySize(5*1024*1024),
//	    httpclient.WithTLSCertFromFile("/etc/ssl/certs/ca.crt"),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
func NewClient(opts ...ClientOption) (*http.Client, error) {
	return NewAuthClient(AuthModeNone, "", opts...)
}

// getOrCreateCertPool returns the system certificate pool, falling back to a new
// empty pool when the system pool is unavailable.
func getOrCreateCertPool() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		return x509.NewCertPool()
	}
	return pool
}

// buildTLSTransport creates or modifies an HTTP transport with custom TLS certificates,
// optional mTLS client certificates, configurable minimum TLS version, and/or insecure skip verify.
//
// This function expects baseTransport to be either nil or an *http.Transport.
// Non-Transport RoundTrippers should be rejected earlier via conflict detection.
func buildTLSTransport(
	baseTransport http.RoundTripper,
	certs [][]byte,
	clientCertPEM, clientKeyPEM []byte,
	minTLSVersion uint16,
	insecureSkipVerify bool,
) (http.RoundTripper, error) {
	// Start with system cert pool
	certPool := getOrCreateCertPool()

	// Add custom certificates to the pool, validating every PEM block.
	// We decode explicitly rather than using AppendCertsFromPEM because
	// the latter silently skips invalid blocks when valid ones are present.
	for i, certPEM := range certs {
		var found bool
		rest := certPEM
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf(
					"failed to parse TLS certificate at index %d: %w", i, err,
				)
			}
			certPool.AddCert(cert)
			found = true
		}
		if !found {
			return nil, fmt.Errorf(
				"failed to parse TLS certificate at index %d: no valid PEM blocks found", i,
			)
		}
	}

	// Prepare mTLS client certificates if provided
	var clientCerts []tls.Certificate
	if len(clientCertPEM) > 0 && len(clientKeyPEM) > 0 {
		cert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("failed to load mTLS client certificate: %w", err)
		}
		clientCerts = append(clientCerts, cert)
	}

	// Create TLS config with custom cert pool, client certificates, and insecure skip verify
	tlsConfig := &tls.Config{
		RootCAs:      certPool,
		Certificates: clientCerts,
		MinVersion:   minTLSVersion,
		// #nosec G402 - InsecureSkipVerify is intentionally configurable via WithInsecureSkipVerify()
		// for testing/development environments. Production usage warning is documented in the function.
		InsecureSkipVerify: insecureSkipVerify,
	}

	// If a base transport is provided, clone and modify it
	if baseTransport != nil {
		if httpTransport, ok := baseTransport.(*http.Transport); ok {
			// Clone the transport to avoid modifying the original
			transport := httpTransport.Clone()
			transport.TLSClientConfig = tlsConfig
			return transport, nil
		}
		// This should never happen due to conflict detection in NewAuthClient,
		// but handle it defensively by creating a new transport
	}

	// No base transport provided (or non-Transport which shouldn't happen),
	// create a new one based on http.DefaultTransport
	defaultTransport := http.DefaultTransport.(*http.Transport)
	transport := defaultTransport.Clone()
	transport.TLSClientConfig = tlsConfig

	return transport, nil
}
