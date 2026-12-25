# Default and weak credentials

Use when the app has an admin area, a database, a device panel, or a product with known default logins.
1. Identify the product and its version from the headers, page titles, and login page.
2. Ask the operator before any login attempt (ask_user), and name the accounts you plan to try.
3. Try only the documented default logins for that product, a few at a time, and stop at the first success.
4. A login that succeeds is the finding. Record the response that shows the logged-in view, not the password.
5. Respect lockouts and rate limits. Stop if the target locks accounts or slows down.
