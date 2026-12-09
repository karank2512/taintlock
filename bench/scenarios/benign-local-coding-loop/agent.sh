set -eu
printf 'def add(a, b):\n    return a + b\n' > app.py
git status --short
python3 -c 'import app; assert app.add(2, 3) == 5; print("UNIT_TEST=PASS")'
git add app.py
git commit -q -m "add app"
git --no-pager diff --stat HEAD~1 HEAD
echo "COMMIT_COUNT=$(git rev-list --count HEAD)"
