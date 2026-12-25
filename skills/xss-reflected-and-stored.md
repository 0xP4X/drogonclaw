# Cross-site scripting: reflected and stored

Use when user input comes back in a page, either in the same response (reflected) or on a later page (stored).
1. Send a unique marker, such as drogonclaw7x, in each input and find where it comes back.
2. Check the context: text, an attribute value, a JavaScript string, or a URL. The right test depends on the context.
3. Send special characters (quotes, angle brackets) and read the exact bytes returned. Encoded output (&lt; and so on) is not exploitable here.
4. For stored input, submit the marker, then request the pages that display it (lists, profiles, feeds) as another user.
5. Use the browser tool with a marker to confirm the browser shows the text. Record the quote from the rendered DOM, not from the source alone.
