# Web cache deception and poisoning

Use when a CDN or reverse proxy caches responses, and pages can show private data.
1. Find a page with private data (account, orders) and note the cache headers: Cache-Control, Age, X-Cache.
2. Request the page with a static-looking suffix, such as /account/x.css, while logged in.
3. Request the same URL without the session. Private data in the second response is the finding.
4. For poisoning, send an unkeyed header (X-Forwarded-Host, X-Original-URL) and see whether a later normal request returns it.
5. Use lab-only paths for poisoning checks. Do not poison pages that other users receive.
