# HTTP method and override tampering

Use when access control or input checks may depend on the HTTP method or on override headers.
1. Map the allowed methods on a protected endpoint with OPTIONS, and note any Allow header.
2. Request the endpoint with other methods (PUT, PATCH, DELETE, TRACE) that the route may not check.
3. Try override headers (X-HTTP-Method-Override, X-Original-URL) on a path that is denied normally.
4. A request that succeeds where the normal one is denied is the candidate. Confirm that the same change happens to the same object.
5. Record both responses. Do not use DELETE or PUT on data that is not yours to change.
