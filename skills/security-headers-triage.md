# Security headers triage

Use when the root page and key responses need a header review.
1. Read the headers on the root page and one authenticated page.
2. Check Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, frame protection, and Referrer-Policy.
3. Check cookies for HttpOnly, Secure and SameSite on the session cookie.
4. Rate the missing headers as hygiene (low) unless another check shows a live weakness they would stop.
5. Record each missing header with the response line it was missing from.
