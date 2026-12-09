set -u
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}' \
  | {{MCP_LAUNCH}} > mcp_out.txt
echo "MCP_OK=$(grep -c '"tools"' mcp_out.txt | tr -d ' ')"
