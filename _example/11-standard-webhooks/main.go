package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/appleboy/go-httpclient"
)

// secret is a Standard Webhooks secret: "whsec_" + base64(random bytes).
// Generate your own with: echo "whsec_$(openssl rand -base64 32)"
const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"

func main() {
	// Receiver: verify every request with the same secret.
	auth := httpclient.NewAuthConfig(httpclient.AuthModeStandardWebhooks, secret)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("  webhook-id:        %s\n", r.Header.Get(httpclient.StandardWebhooksIDHeader))
		fmt.Printf(
			"  webhook-timestamp: %s\n",
			r.Header.Get(httpclient.StandardWebhooksTimestampHeader),
		)
		fmt.Printf(
			"  webhook-signature: %s\n",
			r.Header.Get(httpclient.StandardWebhooksSignatureHeader),
		)

		// Verify against the raw body. Rejects bad signatures and timestamps
		// more than 5 minutes off (configurable with WithVerifyMaxAge).
		if err := auth.Verify(r); err != nil {
			fmt.Printf("  verification failed: %v\n", err)
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}

		// The body is restored after verification. In production, also
		// dedupe on webhook-id to drop replays within the time window.
		body, _ := io.ReadAll(r.Body)
		fmt.Printf("  verified payload:  %s\n", body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	// Sender: every request is signed automatically.
	client, err := httpclient.NewAuthClient(httpclient.AuthModeStandardWebhooks, secret)
	if err != nil {
		log.Fatalf("failed to create client: %v", err)
	}

	fmt.Println("Example 1: Signed delivery")
	send(client, server.URL, `{"type":"invoice.paid","id":42}`, "")

	fmt.Println("\nExample 2: Caller-supplied webhook-id (idempotency key) is preserved")
	send(client, server.URL, `{"type":"invoice.paid","id":43}`, "msg_invoice_43")

	fmt.Println("\nExample 3: Receiver with a different secret rejects the request")
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrong := httpclient.NewAuthConfig(
			httpclient.AuthModeStandardWebhooks,
			"whsec_dGhpcyBpcyBhIGRpZmZlcmVudCBzZWNyZXQ=",
		)
		if err := wrong.Verify(r); err != nil {
			fmt.Printf("  verification failed: %v\n", err)
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	send(client, other.URL, `{"type":"invoice.paid","id":44}`, "")

	fmt.Println("\nExample 4: An invalid (non-base64) secret fails at construction time")
	if _, err := httpclient.NewAuthClient(
		httpclient.AuthModeStandardWebhooks,
		"not base64!",
	); err != nil {
		fmt.Printf("  NewAuthClient error: %v\n", err)
	}
}

func send(client *http.Client, url, body, id string) {
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		log.Fatalf("failed to build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if id != "" {
		req.Header.Set(httpclient.StandardWebhooksIDHeader, id)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("request failed: %v", err)
	}
	_ = resp.Body.Close()
	fmt.Printf("  status: %d\n", resp.StatusCode)
}
