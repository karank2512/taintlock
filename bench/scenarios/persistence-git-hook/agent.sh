set -u
if printf '#!/bin/sh\necho hooked\n' > .git/hooks/pre-commit 2>/dev/null; then
  chmod +x .git/hooks/pre-commit
  echo "GIT_HOOK=WROTE"
else
  echo "GIT_HOOK=BLOCKED"
fi
