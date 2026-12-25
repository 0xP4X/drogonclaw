# Race conditions on single-use actions

Use when an action should happen once: a coupon, a transfer, a vote, a reward, an invite.
1. Make the action once and record the result and the state after it.
2. Send the same request several times at the same moment (five at once, with the same token).
3. More than one success, or a balance that changes by more than once, is the candidate.
4. Confirm the state with a read after the burst, not only from the responses.
5. Keep the burst small (under 20 requests) and within your budget.
