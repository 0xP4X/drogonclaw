# DOM-based XSS through the browser

Use when a page builds its content in JavaScript from the URL, the hash, or storage.
1. Read the page scripts (browser tool lists them) for sinks: innerHTML, document.write, eval, location, and jQuery html().
2. Find the sources the script reads: location.hash, location.search, document.referrer, localStorage.
3. Put a marker in the source (for example #drogonclaw7x) and render the page with the browser tool and the marker option.
4. If the marker lands in the DOM in a sink position without encoding, that is the candidate. Quote the rendered DOM.
5. Do not claim script execution unless the browser output shows it.
