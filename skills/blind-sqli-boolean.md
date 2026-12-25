# Blind SQL injection by true and false conditions

Use when no error text is shown but two conditions give different responses.
1. Confirm an always-true and an always-false condition give different sizes or content.
2. Extract data one character at a time with substring comparisons, only if the speed is worth it.
3. Stop once the value is confirmed; do not dump more than the objective needs.
