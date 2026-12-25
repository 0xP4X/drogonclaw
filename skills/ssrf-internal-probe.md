# Server-side request forgery (SSRF) probe

Use when the app fetches a URL that you supply (an image URL, a webhook, a preview, an import).
1. Find the parameter that takes a URL. Note any allowlist error messages.
2. Point it at a host you control only in a lab, and at the loopback address (127.0.0.1) on the target port. Compare the response with a public URL.
3. A response that carries content from the internal address is the candidate. Quote that content.
4. Test for an allowlist bypass with a domain that merely contains an allowed name, as in redirect-allowlist-bypass.
5. Stay in scope. Never point the request at a host the operator did not name.
