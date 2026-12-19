#!/bin/sh
# Runs the browser tests (tests/e2e) from this machine: headless Chromium or Chrome, Node 22 or later, and Docker access
# to the iTop container for the test data. No package to install.
#
#   ITOP_AUTH_USER=admin ITOP_AUTH_PWD=... tests/run-e2e.sh
#
# ITOP_BROWSER_URL: iTop as the browser reaches it (default http://localhost:8081/). CHROME_BIN: the browser to use.
# CONTAINER, EXT_DIR: as for run-tests.sh.
set -eu
cd "$(dirname "$0")/e2e"
exec node --test --test-concurrency=1 "$@" ./*.test.mjs
