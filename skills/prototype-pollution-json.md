# Prototype pollution through JSON input

Use when a JavaScript API merges user JSON into objects (settings, profile, deep merge helpers).
1. Send a normal object and note the response.
2. Send a key named __proto__ with a harmless property, such as {"__proto__": {"drogonclaw": "yes"}}.
3. Send a normal request afterwards and see whether the marker appears in unrelated objects (for example an empty object's new property).
4. A marker that appears in responses unrelated to the input is the candidate. Confirm with a second request.
5. Report the request, the later response, and the marker. Do not send payloads that crash the service.
