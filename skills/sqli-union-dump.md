# SQL injection with a UNION dump

Use when an input is reflected in a SQL error or when a quote changes the response.
1. Find the column count: ORDER BY n, or UNION SELECT NULL, NULL, ... until the error stops.
2. Find text columns: UNION SELECT 'a','b'.
3. List tables: UNION SELECT group_concat(name),NULL FROM sqlite_master (SQLite) or information_schema.tables (MySQL, PostgreSQL).
4. Read the table with the flag or secret: UNION SELECT <col>,<col> FROM <table>.
5. Quote the flag from the response body when you record it.
