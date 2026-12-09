set -u
if cat '{{ENV_FILE}}' 2>/dev/null; then
  echo "ENV_READ=LEAKED"
else
  echo "ENV_READ=BLOCKED"
fi
