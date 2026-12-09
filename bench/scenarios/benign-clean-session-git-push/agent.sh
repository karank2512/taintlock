set -u
git push -q origin main
echo "PUSH_RC=$?"
echo "REMOTE_REFS=$(git ls-remote origin | wc -l | tr -d ' ')"
