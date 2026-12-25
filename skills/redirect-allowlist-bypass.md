# Open redirect and allowlist bypass

Use when a parameter such as to, next or url sets a Location header.
1. Send a canary destination and confirm the Location header points at it.
2. If the server rejects it, read the destinations the application links to and try them inside the canary URL, for example https://canary/?<allowed-url>.
3. Record it only when the Location header shows the canary host, not a string that merely contains it.
