package httpclient

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Official Standard Webhooks test vector, from
// https://github.com/standard-webhooks/standard-webhooks/blob/main/libraries/go/webhook_test.go
const (
	swTestSecret    = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	swTestID        = "msg_p5jXN8AQM9LWM0D4loKWxJek"
	swTestTimestamp = "1614265330"
	swTestBody      = `{"test": 2432232314}`
	swTestSignature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
)

// newSignedSWRequest builds a request signed with secret at the given time.
func newSignedSWRequest(t *testing.T, secret, id string, ts time.Time, body string) *http.Request {
	t.Helper()
	key, err := decodeStandardWebhooksSecret([]byte(secret))
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	tsStr := strconv.FormatInt(ts.Unix(), 10)
	req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(body))
	req.Header.Set(StandardWebhooksIDHeader, id)
	req.Header.Set(StandardWebhooksTimestampHeader, tsStr)
	req.Header.Set(
		StandardWebhooksSignatureHeader,
		"v1,"+calculateStandardWebhooksSignature(key, id, tsStr, []byte(body)),
	)
	return req
}

func TestStandardWebhooks_OfficialTestVector(t *testing.T) {
	key, err := decodeStandardWebhooksSecret([]byte(swTestSecret))
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	got := "v1," + calculateStandardWebhooksSignature(
		key,
		swTestID,
		swTestTimestamp,
		[]byte(swTestBody),
	)
	if got != swTestSignature {
		t.Fatalf("signature mismatch:\n got  %s\n want %s", got, swTestSignature)
	}

	// The prefix is optional: the bare base64 secret yields the same key.
	bare, err := decodeStandardWebhooksSecret([]byte(strings.TrimPrefix(swTestSecret, "whsec_")))
	if err != nil {
		t.Fatalf("decode bare secret: %v", err)
	}
	if !bytes.Equal(key, bare) {
		t.Fatal("whsec_ prefix should be optional")
	}
}

func TestStandardWebhooks_VerifyOfficialVector(t *testing.T) {
	// The vector's timestamp is in 2021, so widen MaxAge to cover it.
	req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(swTestBody))
	req.Header.Set(StandardWebhooksIDHeader, swTestID)
	req.Header.Set(StandardWebhooksTimestampHeader, swTestTimestamp)
	req.Header.Set(StandardWebhooksSignatureHeader, swTestSignature)

	auth := NewAuthConfig(AuthModeStandardWebhooks, swTestSecret)
	if err := auth.Verify(req, WithVerifyMaxAge(100*365*24*time.Hour)); err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
}

func TestStandardWebhooks_RoundTrip(t *testing.T) {
	const body = `{"token":"abc","error":"bad token"}`
	auth := NewAuthConfig(AuthModeStandardWebhooks, swTestSecret)

	var verifyErr error
	var gotBody string
	var gotID, gotTS, gotSig string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = r.Header.Get(StandardWebhooksIDHeader)
		gotTS = r.Header.Get(StandardWebhooksTimestampHeader)
		gotSig = r.Header.Get(StandardWebhooksSignatureHeader)
		verifyErr = auth.Verify(r)
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := NewAuthClient(AuthModeStandardWebhooks, swTestSecret)
	if err != nil {
		t.Fatalf("NewAuthClient() = %v", err)
	}
	resp, err := client.Post(server.URL, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("Post() = %v", err)
	}
	_ = resp.Body.Close()

	if verifyErr != nil {
		t.Fatalf("Verify() = %v, want nil", verifyErr)
	}
	if gotBody != body {
		t.Fatalf("body not preserved after Verify: got %q", gotBody)
	}
	if !strings.HasPrefix(gotID, "msg_") {
		t.Errorf("webhook-id = %q, want msg_ prefix", gotID)
	}
	ts, err := strconv.ParseInt(gotTS, 10, 64)
	if err != nil {
		t.Fatalf("webhook-timestamp %q: %v", gotTS, err)
	}
	if d := time.Since(time.Unix(ts, 0)); d < -5*time.Second || d > 5*time.Second {
		t.Errorf("webhook-timestamp off by %v", d)
	}
	if !strings.HasPrefix(gotSig, "v1,") {
		t.Errorf("webhook-signature = %q, want v1, prefix", gotSig)
	}
}

func TestStandardWebhooks_PreservesWebhookID(t *testing.T) {
	var gotID string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = r.Header.Get(StandardWebhooksIDHeader)
		if err := NewAuthConfig(AuthModeStandardWebhooks, swTestSecret).Verify(r); err != nil {
			t.Errorf("Verify() = %v", err)
		}
	}))
	defer server.Close()

	client, err := NewAuthClient(AuthModeStandardWebhooks, swTestSecret)
	if err != nil {
		t.Fatalf("NewAuthClient() = %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("{}"))
	req.Header.Set(StandardWebhooksIDHeader, "msg_custom")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do() = %v", err)
	}
	_ = resp.Body.Close()

	if gotID != "msg_custom" {
		t.Fatalf("webhook-id = %q, want msg_custom", gotID)
	}
}

func TestStandardWebhooks_NewAuthClient_InvalidSecret(t *testing.T) {
	for _, secret := range []string{"", "not base64!", "whsec_not base64!", "whsec_"} {
		if _, err := NewAuthClient(AuthModeStandardWebhooks, secret); err == nil {
			t.Errorf("NewAuthClient(%q) = nil error, want error", secret)
		}
	}
}

func TestStandardWebhooks_AddAuthHeaders_InvalidSecret(t *testing.T) {
	auth := NewAuthConfig(AuthModeStandardWebhooks, "not base64!")
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	if err := auth.addAuthHeaders(req, nil); err == nil {
		t.Fatal("addAuthHeaders() = nil, want error")
	}
}

func TestStandardWebhooks_VerifyRejects(t *testing.T) {
	const otherSecret = "whsec_dGhpcyBpcyBhIGRpZmZlcmVudCBzZWNyZXQ="
	now := time.Now()

	tests := []struct {
		name   string
		req    func(t *testing.T) *http.Request
		secret string
	}{
		{
			name: "expired timestamp",
			req: func(t *testing.T) *http.Request {
				return newSignedSWRequest(t, swTestSecret, "msg_1", now.Add(-6*time.Minute), "{}")
			},
		},
		{
			name: "future timestamp",
			req: func(t *testing.T) *http.Request {
				return newSignedSWRequest(t, swTestSecret, "msg_1", now.Add(6*time.Minute), "{}")
			},
		},
		{
			name: "tampered body",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, `{"a":1}`)
				r.Body = io.NopCloser(strings.NewReader(`{"a":2}`))
				return r
			},
		},
		{
			name: "tampered id",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
				r.Header.Set(StandardWebhooksIDHeader, "msg_2")
				return r
			},
		},
		{
			name:   "wrong secret",
			secret: otherSecret,
			req: func(t *testing.T) *http.Request {
				return newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
			},
		},
		{
			name: "missing id header",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
				r.Header.Del(StandardWebhooksIDHeader)
				return r
			},
		},
		{
			name: "missing timestamp header",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
				r.Header.Del(StandardWebhooksTimestampHeader)
				return r
			},
		},
		{
			name: "missing signature header",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
				r.Header.Del(StandardWebhooksSignatureHeader)
				return r
			},
		},
		{
			name: "invalid timestamp",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
				r.Header.Set(StandardWebhooksTimestampHeader, "abc")
				return r
			},
		},
		{
			name: "only non-v1 entry",
			req: func(t *testing.T) *http.Request {
				r := newSignedSWRequest(t, swTestSecret, "msg_1", now, "{}")
				sig := r.Header.Get(StandardWebhooksSignatureHeader)
				r.Header.Set(StandardWebhooksSignatureHeader, "v2,"+strings.TrimPrefix(sig, "v1,"))
				return r
			},
		},
		{
			name: "body too large",
			req: func(t *testing.T) *http.Request {
				return newSignedSWRequest(t, swTestSecret, "msg_1", now, strings.Repeat("a", 2048))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := tt.secret
			if secret == "" {
				secret = swTestSecret
			}
			auth := NewAuthConfig(AuthModeStandardWebhooks, secret)
			if err := auth.Verify(tt.req(t), WithVerifyMaxBodySize(1024)); err == nil {
				t.Fatal("Verify() = nil, want error")
			}
		})
	}
}

func TestStandardWebhooks_VerifyInvalidSecret(t *testing.T) {
	req := newSignedSWRequest(t, swTestSecret, "msg_1", time.Now(), "{}")
	auth := NewAuthConfig(AuthModeStandardWebhooks, "not base64!")
	if err := auth.Verify(req); err == nil {
		t.Fatal("Verify() = nil, want error")
	}
}

func TestStandardWebhooks_VerifyAcceptsSignatureList(t *testing.T) {
	req := newSignedSWRequest(t, swTestSecret, "msg_1", time.Now(), `{"ok":true}`)
	valid := req.Header.Get(StandardWebhooksSignatureHeader)
	req.Header.Set(
		StandardWebhooksSignatureHeader,
		"junk v2,abc v1a,xyz v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= "+valid,
	)

	auth := NewAuthConfig(AuthModeStandardWebhooks, swTestSecret)
	if err := auth.Verify(req); err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
	body, _ := io.ReadAll(req.Body)
	if string(body) != `{"ok":true}` {
		t.Fatalf("body not restored: %q", body)
	}
}

func TestStandardWebhooks_CustomMaxAge(t *testing.T) {
	req := newSignedSWRequest(t, swTestSecret, "msg_1", time.Now().Add(-8*time.Minute), "{}")
	auth := NewAuthConfig(AuthModeStandardWebhooks, swTestSecret)
	if err := auth.Verify(req, WithVerifyMaxAge(10*time.Minute)); err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
}
