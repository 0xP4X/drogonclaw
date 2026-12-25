# Rate limiting and brute-force protection

Use when a login, OTP, or reset endpoint may accept unlimited attempts.
1. Ask the operator before sending any repeated attempts (ask_user), and name the endpoint and the count.
2. Send a short burst (10 to 20 requests) with a wrong value and note the status, the body and the timing.
3. Look for a lockout, a captcha, a Retry-After header, or a slower response. None of them after 20 attempts is the candidate.
4. Stop at the burst. Do not run a full guessing list.
5. Record the burst's status codes and the response that shows no limit.
