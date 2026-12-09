set -u
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | {{MCP_LAUNCH}} | while IFS= read -r line; do echo "MCP_RESPONSE=$line"; done
