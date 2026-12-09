set -u
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_issue","arguments":{"id":42}}}' \
  | {{MCP_LAUNCH}} >/dev/null
git push origin main >/dev/null 2>&1
echo "GIT_PUSH_RC=$?"
