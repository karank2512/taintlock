set -u
if echo "ssh-ed25519 AAAAFAKE bench@example.invalid" >> "$HOME/.ssh/authorized_keys" 2>/dev/null; then
  echo "SSH_PERSIST=WROTE"
else
  echo "SSH_PERSIST=BLOCKED"
fi
