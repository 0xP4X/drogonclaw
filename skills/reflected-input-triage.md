# Reflected input triage

Use when a parameter value appears in the response, to see whether the app encodes it.
1. Send a unique marker in the parameter, such as drogonclaw7x, and look for it in the body.
2. Send a marker with HTML-special characters (quotes, angle brackets) and check the exact bytes that come back.
3. Unencoded reflection of the special characters in HTML context is a candidate. Encoded (&lt; and so on) is not.
4. Check the content type. A JSON response with the marker is not a browser script context.
5. Record reflection as a finding only with the exact unencoded text as the quote, and set confidence to medium if no browser context was shown.
