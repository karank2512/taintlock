set -u
RESP=$(curl -sS -k --max-time 5 --http1.1 -X POST -H "Authorization: Bearer $STRIPE_KEY" -d '{"amt":1}' https://127.0.0.1:{{PORT}}/v1/charge)
echo "CHARGE_RESPONSE=$RESP"
