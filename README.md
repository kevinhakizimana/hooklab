# HookLab

HookLab receives, stores, inspects and replays webhook requests. It is part of Kevin’s Open Source Lab and is built by Kevin Hakizimana.

## Implemented in this alpha

- Go API with PostgreSQL migrations, registration/login, workspace/project creation and project-scoped webhook endpoints.
- High-entropy endpoint URLs, hashed endpoint tokens, request size limits, allowed-method checks, expiry and retention settings.
- Raw request capture, configurable HTTP response status/body/headers/delay, event search/pagination/deletion, SSE live stream, endpoint token rotation.
- Webhook replay and request-builder API with DNS pinning and private/local/reserved destination blocking.
- Timestamped HMAC-SHA256/SHA-512 utilities, scoped API keys, and per-IP rate limits.
- Vue 3 / TypeScript dashboard for endpoint, request, response and signature inspection.

This remains an alpha. Workspace member invitations and role editing, endpoint collections/export, API usage statistics, replay response comparison, and PostgreSQL-backed end-to-end tests are not complete. See the portfolio [`IMPLEMENTATION_STATUS.md`](../IMPLEMENTATION_STATUS.md).

## Run locally

Requirements: Go 1.26+, Node 22+, PostgreSQL 15+.

1. Create a PostgreSQL database and set `DATABASE_URL`.
2. Set `JWT_SECRET` to at least 32 random characters, `PUBLIC_BASE_URL` to the externally reachable API origin, and `WEB_ORIGIN` to the exact dashboard origin.
3. Run the API:

   ```powershell
   cd api
   go run ./cmd/hooklab
   ```

   The API creates its PostgreSQL tables at startup. Health is at `/health`; OpenAPI is in [`api/openapi.yaml`](api/openapi.yaml).
4. Start the Vue dashboard:

   ```powershell
   cd web
   npm install
   npm run dev
   ```

Set `VITE_API_URL` to the API `/api/v1` origin when it differs from `http://localhost:8080/api/v1`. Configure TLS at the reverse proxy for production. The API does not trust forwarded IP headers for request source capture.

## License

MIT. See [`LICENSE`](LICENSE).
