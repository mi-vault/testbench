# Security Policy

TestBench is open source (`MIT`), so **anyone can inspect every line of code**. Security therefore relies strictly on cryptographic verification, environment-injected secrets, fail-closed defaults, and route isolation — never obscurity.

## Built-In Open-Source Guardrails

1. **Zero Secret Disclosure:** `.env` files and local `.db` databases are git-ignored. `Settings.from_env()` fails fast if secrets are short (`< 32` chars) or match template placeholders, and refuses `DEBUG=true` in production.
2. **Route & Data Isolation:** All analytics exports, raw error traces, reporter metadata, project configuration, and DLQ state live strictly behind `/v1/admin/*` routes authenticated in constant time (`hmac.compare_digest`). Public summaries only expose aggregate metrics.
3. **Form & Payload Hardening:** Strict length limits, allowlisted enums, control-character stripping, XSS escaping (`html.escape(..., quote=True)`), strict CSP (`default-src 'none'`), and log redaction.
4. **Abuse Protection:** Sliding-window rate limiting, payload-checked `Idempotency-Key` dedup, and 300-second anti-replay windows on signed webhooks.

## Reporting a Vulnerability

Please report vulnerabilities privately to **glokrex@gmail.com** rather than opening a public issue.
