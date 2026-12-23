# HookLab alpha status

Built: Go/PostgreSQL API; account/workspace/project setup; unique secret webhook URLs; raw body/header/query/source capture; request size and method limits; configurable simulated response status/body/headers/delay; filtering, pagination, deletion, and SSE event stream; endpoint expiration/retention and secret rotation; HMAC-SHA256/SHA-512 generation/verification; scoped hashed API keys; request builder and custom replay with DNS-pinned SSRF protection; rate limiting; Vue 3 / TypeScript dashboard.

Verification: `api/go test ./...` and `web/npm run build` pass. The Go tests cover HMAC, stale timestamps, scope mapping, CORS/rate limits, and private/reserved destination blocks.

Outstanding: workspace editing/deletion, member invitations and role UI, project deletion/activity statistics, event export and bulk selection UI, replay response comparison, and PostgreSQL-backed acceptance tests. No PostgreSQL or Docker runtime was available, so database migrations and real capture were not exercised. This is an alpha, not a production deployment.
