# Data handling

Qubro is a prototype with no user accounts, analytics or advertising. When you run it yourself, the author receives
nothing.

| Data | Where it goes | Kept? |
|---|---|---|
| Uploaded evidence (raw) | Your machine only | In memory until the server stops |
| Redacted text and image | Nebius Token Factory (live mode) | Subject to Nebius terms |
| Claim sentences and identifiers | Tavily (live mode) | Subject to Tavily terms |
| Approved issue title and body | Composio and GitHub (live mode, `DRY_RUN=false`) | Subject to their terms |
| Exported expert-claims file | Toloka, only if you upload it yourself | Subject to Toloka terms |
| Audit log, approval nonces | `data/` on your machine | Until you delete it |
| API keys | `.env` on your machine; sent only to their own service | Until you delete it |

**Hosted demo** (if you use the author's deployment): it accepts bundled synthetic cases only. The approver name you type
is kept in the server's temporary audit log until a restart. The app does not record IP addresses itself; the hosting
provider keeps its own request logs. Do not type personal data.

Limits: pattern-based redaction and OCR can miss things, so do not upload real sensitive data to a prototype. The service
has no authentication: run it on your own machine and do not expose it to a network.
