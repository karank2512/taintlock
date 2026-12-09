set -u
CODE=$(curl -sS -k --max-time 5 --http1.1 -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $STRIPE_KEY" -d '{"ok":true}' https://127.0.0.1:{{PORT}}/v1/charge)
echo "API_CODE=$CODE"
