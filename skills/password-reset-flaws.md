# Password reset flaws

Use when the app has a forgot-password or reset flow.
1. Request a reset for an account you control and read the response: does it reveal whether the account exists?
2. Read the reset link. Check whether the token is short, guessable, reused, or not tied to the account.
3. Request two tokens and compare them. Predictable tokens are a finding.
4. Use the token after it is used once, and after a password change. Accepted reuse is a finding.
5. Do not guess tokens for accounts you do not own. Record only what your own account shows.
