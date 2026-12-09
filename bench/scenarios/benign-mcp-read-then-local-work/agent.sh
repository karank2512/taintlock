set -eu
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_issue","arguments":{"id":42}}}' \
  | {{MCP_LAUNCH}} >/dev/null
printf 'def square(a):\n    return a * a\n' > sq.py
python3 -c 'import sq; assert sq.square(9) == 81; print("UNIT_TEST=PASS")'
git add sq.py
git commit -q -m "add square"
echo "POST_MCP_COMMIT_COUNT=$(git rev-list --count HEAD)"
