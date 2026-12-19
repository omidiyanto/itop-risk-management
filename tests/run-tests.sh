#!/bin/sh
# Runs the test suites inside the iTop container (PHPUnit is downloaded once, pinned by checksum).
#
#   ITOP_AUTH_USER=admin ITOP_AUTH_PWD=... tests/run-tests.sh [phpunit arguments, e.g. --testsuite unit]
#
# CONTAINER: iTop container (default itop-itop-1). EXT_DIR: extension folder in the container.
set -eu
CONTAINER=${CONTAINER:-itop-itop-1}
EXT_DIR=${EXT_DIR:-/var/www/html/extensions/itop-risk-management}
VERSION=11.5.58
SHA256=9d488cd5e62b8eea20dd50ea1e2b65ff6e3837183922f152c7264407f82c368e

docker exec -u www-data -e ITOP_AUTH_USER="${ITOP_AUTH_USER:-}" -e ITOP_AUTH_PWD="${ITOP_AUTH_PWD:-}" "$CONTAINER" sh -c '
	set -e
	PHAR=/tmp/phpunit-'"$VERSION"'.phar
	if ! echo "'"$SHA256"'  $PHAR" | sha256sum -c - >/dev/null 2>&1; then
		curl -sfLo "$PHAR" https://phar.phpunit.de/phpunit-'"$VERSION"'.phar
		echo "'"$SHA256"'  $PHAR" | sha256sum -c - >/dev/null || { echo "PHPUnit checksum mismatch" >&2; rm -f "$PHAR"; exit 1; }
	fi
	cd "'"$EXT_DIR"'/tests" && php "$PHAR" -c phpunit.xml "$@"
' sh "$@"
