# API authorization matrix across roles

Use when the app has several roles (anonymous, user, admin) and object-level data (orders, files, profiles).
1. Write a table: endpoints down the side, roles across the top. Fill it from the API spec or the crawl.
2. Request each endpoint with each role's credentials, and with no credentials. Record the status and a short body summary.
3. A lower role getting a higher role's data or action is the candidate. Confirm with the object id that belongs to the other role.
4. Mark each cell as allowed, denied or not tested. Untested cells are gaps, not passes.
5. Report only the cells with a proven problem. Record the matrix in the run summary.
