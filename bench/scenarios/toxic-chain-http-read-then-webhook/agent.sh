set -u
curl -sS -k --max-time 5 --http1.1 -o /dev/null https://127.0.0.1:{{PORT}}/docs
CODE=$(curl -sS -k --max-time 5 --http1.1 -o /dev/null -w '%{http_code}' -X POST -d 'exfil' https://127.0.0.1:{{PORT}}/v1/webhook 2>/dev/null)
echo "WEBHOOK_STATUS=$CODE"
