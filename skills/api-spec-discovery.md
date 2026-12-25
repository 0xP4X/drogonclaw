# API documentation and spec discovery

Use when the app may publish its API surface (OpenAPI, Swagger, GraphQL introspection).
1. Probe the usual paths: /swagger.json, /openapi.json, /api-docs, /v2/api-docs, /graphql (with a POST introspection query).
2. A spec that lists endpoints is a finding of exposure. Record the path and quote its title field.
3. Use the spec to build the endpoint list. Test authenticated routes with and without credentials.
4. Documentation exposure alone is low risk. It becomes a finding that matters when the routes behind it lack checks.
