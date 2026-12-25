# GraphQL schema and access checks

Use when the app exposes a /graphql endpoint.
1. Send a POST with a simple query (for example { __typename }) to find the endpoint and check it answers.
2. Send an introspection query. A full schema in the response means introspection is enabled. Record the type names.
3. Use the schema to list queries and mutations that return other users' data or change state, and test them as an anonymous user and as a normal user.
4. Check whether batching or aliases allow many lookups in one request, which can bypass per-request limits.
5. Introspection alone is low risk. Report an access problem only with a response that shows data the caller should not see.
