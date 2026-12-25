# Business logic and value tampering

Use when the app computes prices, quantities, discounts, limits or roles on the server from client input.
1. Read the normal flow and write down the values the client sends: price, quantity, discount, role, user id.
2. Change one value at a time to an impossible but accepted value (a negative quantity, a higher discount, another user's id).
3. Check the total or the state afterwards, with a read request, not only the status code.
4. A server that accepts the change and stores it is the candidate. Record the before and after values.
5. Keep changes to your own test account and to data you are allowed to change.
