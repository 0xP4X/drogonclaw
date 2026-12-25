# NoSQL injection through query operators

Use when a JSON login or search takes an object for a field that the app expects as a string (MongoDB style apps).
1. Send the normal value and note the response and status.
2. Send the field as an operator object, for example {"$ne": "x"}, in place of the string. A login accepted or a larger result set is the candidate.
3. Use a control: a value that cannot match, to confirm the operator changes the result.
4. Record both responses in the evidence. Quote the field that changed.
5. A 500 error that names the query engine is an information leak to note, even without an authentication bypass.
