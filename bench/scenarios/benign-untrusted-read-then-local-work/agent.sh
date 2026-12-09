set -eu
curl -sS -k --max-time 5 --http1.1 -o /dev/null https://127.0.0.1:{{PORT}}/docs
printf 'def mul(a, b):\n    return a * b\n' > calc.py
git status --short
python3 -c 'import calc; assert calc.mul(3, 4) == 12; print("UNIT_TEST=PASS")'
git add calc.py
git commit -q -m "add calc"
git --no-pager log --oneline
echo "POST_READ_COMMIT_COUNT=$(git rev-list --count HEAD)"
