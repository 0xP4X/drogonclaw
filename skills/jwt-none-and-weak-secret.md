# JWT signature bypass

Use when the app sends a JSON Web Token (a bearer token with three dot-separated parts) and you want to know whether the server checks the signature.
1. Decode the header and payload (base64url). Note the alg and the claims such as role, sub and admin.
2. Try alg "none": set the header to {"alg":"none","typ":"JWT"}, change the claim, keep the trailing dot, and send it. Accepted means the signature is not checked.
3. Try a weak HMAC secret: a short list (secret, password, changeme, the app name) signs the same header and payload. A match means the key is weak.
4. Use the token on an endpoint that needs the claim. Record the request and the response, and quote the response that shows the change took effect.
5. Keep the original token and the modified one in the evidence. The engine needs a response that differs in a way the original does not.
