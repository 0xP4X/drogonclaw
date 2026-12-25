# File upload validation

Use when the app accepts a file (avatar, document, import) and stores or serves it.
1. Upload a normal file of each allowed type and note the stored path and the content type served back.
2. Check whether the server trusts the extension, the Content-Type header, or the file content. Change one at a time.
3. Upload a file whose content differs from its extension (text in a .png name). Accepted and served with an executable type is a finding.
4. Check whether the stored file is served from a path that runs code, and whether it is public without login.
5. Record the upload request and the served response. Delete any test file you created if the app allows it.
