# OS command injection with a timing check

Use when a parameter may be passed to a system command (ping, convert, lookup, export).
1. Record the baseline response time for a normal value, over three requests.
2. Add a shell separator and a fixed delay of 5 seconds to the value, such as a sleep command, and time the request again.
3. A delay that repeats across requests and matches the sleep length is the candidate. Repeat with 10 seconds to rule out network latency.
4. Confirm with a harmless output: a command that prints a unique marker, read from the response body.
5. Keep every command read-only. Never run commands that change files or stop services.
