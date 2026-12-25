# Cross-site request forgery (CSRF) checks

Use when a state-changing request (update profile, change password, transfer) is made with cookies alone.
1. Make the request as a logged-in user and note whether it has a token, a custom header, or only cookies.
2. Replay the request without the token. Accepted means the token is not checked.
3. Replay with the token from a different session. Accepted means the token is not bound to the session.
4. Check SameSite on the session cookie with the headers check; Lax or Strict limits cross-site use.
5. Record the change in the response or in a follow-up read, not only the status code.
