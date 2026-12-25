# Insecure direct object reference (IDOR)

Use when a URL, query or body carries an id (basket, order, user, file) that the app looks up.
1. Log in as one user (or use anonymous access) and read the object the app returns for your own id.
2. Change the id to a neighbour value (id-1, id+1, a small range) and request the same route.
3. A response that returns another user's data with a 200 status is the candidate. A 403 or an empty list is not.
4. Confirm with two different ids that return different data. Quote a field that only the other owner would have.
5. Record the candidate as ruled_out if every id returns your own data or an error.
