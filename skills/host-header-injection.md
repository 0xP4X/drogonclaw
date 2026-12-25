# Host header injection

Use when the app builds links, redirects or password reset URLs from the Host header.
1. Send a request with the normal Host and look for the host name in the body, Location headers and links.
2. Send the same request with a different Host value (a lab name, not a real domain) and see whether it is reflected.
3. A reflected host in a password reset or an absolute redirect is the candidate. Confirm with a second request.
4. Try X-Forwarded-Host as well, since proxies may pass it through.
5. Record the request and the response line that shows the reflected value.
