#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run only the resolver under review. The method inventory and tests stay intact.
set -eu
here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
revision=9e4cc7872106644afbf2fd752d74b2ce8ff1485a
git init -q "$work"
cd "$work"
git fetch --quiet --depth 1 https://github.com/w3c/did-resolution-test-suite.git "$revision"
git checkout --quiet --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$revision"
mv resolvers upstream-resolvers
mkdir resolvers
cp "$here/Oovix.json" resolvers/Oovix.json
npm ci --ignore-scripts --no-audit --no-fund
npm run lint
node_modules/.bin/mocha --no-config --timeout 15000 tests/sections/ --reporter spec
