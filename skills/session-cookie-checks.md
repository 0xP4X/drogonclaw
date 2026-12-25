# Session handling and cookie checks

Use when the app uses cookies or tokens to keep users logged in.
1. Log in and record the session cookie names and flags.
2. Log out, then replay the old cookie. Still accepted means the session is not revoked on logout.
3. Change the password and replay the old cookie. Still accepted is a finding.
4. Check whether the session id changes after login (session fixation).
5. Record the cookie flags and the replay responses.
