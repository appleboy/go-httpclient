# Standard Webhooks Example

This example shows how to sign and verify webhooks per the
[Standard Webhooks](https://www.standardwebhooks.com/) specification using
`AuthModeStandardWebhooks`.

## Features

- Wire-compatible with the official Standard Webhooks libraries (Go, Python, Node, Java, Ruby, PHP, ...)
- Three headers: `webhook-id`, `webhook-timestamp`, `webhook-signature`
- Signature: `v1,` + base64(HMAC-SHA256(key, `id.timestamp.body`))
- Replay protection: timestamps more than 5 minutes off are rejected (configurable)
- Caller-supplied `webhook-id` is preserved (use it as an idempotency key)
- Invalid secrets fail at `NewAuthClient` time

## Secret format

Secrets are base64, optionally prefixed with `whsec_` (the same format the official
libraries use). Generate one with:

```bash
echo "whsec_$(openssl rand -base64 32)"
```

## Run

```bash
go run ./_example/11-standard-webhooks
```

## Receiver checklist

- Verify against the **raw** request body, not re-serialized JSON
- Keep clocks in sync (default tolerance is ±5 minutes, see `WithVerifyMaxAge`)
- Dedupe on `webhook-id` to drop replays inside the tolerance window
