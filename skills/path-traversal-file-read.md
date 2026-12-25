# Path traversal and local file read

Use when a parameter names a file, a template or an image on the server.
1. Send a plain value and note the response.
2. Send ../ sequences with growing depth, and the encoded form (%2e%2e%2f), to /etc/passwd.
3. Confirm with the root line: root:x:0:0: must appear in the response, and must be absent from the normal response.
4. If the app appends an extension, try a null-free bypass such as a trailing slash or a path that already ends in the extension.
5. Quote the root line from the body. The engine accepts only that proof.
