# OAuth and OpenID misconfiguration

Use when the app signs users in with an external identity provider (Login with ...).
1. Start the login flow and note the authorization request: client_id, redirect_uri, state, scope.
2. Change redirect_uri to another path on the same host. An accepted redirect to a different path is the candidate.
3. Remove or reuse the state parameter. Accepted without state is a CSRF weakness on login.
4. Check the token response: the access token should not appear in a URL or in the browser history of the callback.
5. Use lab accounts only. Record each request and the redirect the provider returns.
