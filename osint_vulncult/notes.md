# OSINT: https://vulncult.fly.dev/ (2026-12-05)
OBSERVED
- Front end: SPA (Vite-style bundle), CSP script-src nonce, HSTS preload, X-Frame-Options DENY, server "Fly/9bb2ac9a88".
- Host resolves to 66.241.125.37 (getent). Fly.io-hosted.
- robots.txt disallows /admin/, /api/, /runs/. /admin/ returns 404 text/plain.
- security.txt -> security@vulncult.com, PGP at vulncult.com, Expires 2027-10-23. Product brand is VulnCult (vulncult.com).
- Public unauth API: /api/health (v2.0.0), /api/plans, /api/modules (43 modules), /api/advisories (16,163 CVE records), /api/docs, /api/legal (version 2026-10-23), /api/auth/session. /api/account -> 401.
- Bundle references /api/account/assessments, /api/account/analytics; bundle hosts not external.
- Free plan: 1 check/24h, no API. Business $29/mo, API keys, 10k req/mo.
- Source maps: index .js.map returned non-map (not confirmed in detail).
NOT OBSERVED / open
- crt.sh and Wayback lookups failed or returned offline pages; no subdomain or history enumeration completed.
- No WHOIS data for fly.dev retrieved.
- Individual vulncult.com host not confirmed (requests returned no data).
