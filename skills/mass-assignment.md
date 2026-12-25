# Mass assignment

Use when a JSON API creates or updates an object from the request body.
1. Read the object as returned by the API and list its fields, including ones the form does not show (role, isAdmin, price, balance).
2. Send an update with one extra field set to a privileged value.
3. Read the object again. The change persisting is the finding. An ignored field is not.
4. Compare with a request that changes only a normal field, so you know the update works.
5. Record the field name and the before and after values in the evidence.
