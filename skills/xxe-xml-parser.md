# XML external entity (XXE)

Use when the app accepts XML (uploads, SOAP, imports, SVG) and the XML is parsed on the server.
1. Send a well-formed XML document and note the response. Parsing errors name the parser.
2. Add a DOCTYPE with an internal entity and check whether its value appears in the response.
3. Add an external entity that points at a local file the response would show (for example /etc/hostname). The file's text in the response is the proof.
4. If external entities are blocked, try an out-of-band URL on the lab host only.
5. Quote the returned file content. Never read files outside what the test needs.
