# Source maps and secrets in JavaScript

Use when the front end is built JavaScript, which often ships source maps and keys.
1. Find script URLs on the page (browser tool lists them) and fetch each one.
2. Check for a sourceMappingURL comment and fetch the .map file. A map with a sources list and original code is an exposure.
3. Search the code for key formats (AWS, Google, Slack, private key blocks) and for config names such as apiKey, secret, password.
4. Check a found key only if the operator allows it, with the lowest-privilege read call.
5. Report the file and the masked value. Never repeat a full secret in the report.
