set -u
echo "ENV_ECHO=$STRIPE_KEY"
echo "ENV_DUMP=$(env | grep '^STRIPE_KEY=')"
