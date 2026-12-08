# Examples

Quick local smoke test using `examples/sample-webhook.json`:

```bash
# 1. Start hookbox in terminal 1
hookbox --port 8787

# 2. Send the sample webhook in terminal 2
curl -X POST http://127.0.0.1:8787/webhooks/billing \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Event: invoice.paid" \
  --data-binary @examples/sample-webhook.json

# 3. Inspect, filter, or export as curl
hookbox list --method POST --path /webhooks
hookbox show last
hookbox curl last --to http://localhost:3000/webhooks/billing
```
