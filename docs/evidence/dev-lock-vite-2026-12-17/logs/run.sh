#!/bin/sh
# One pass: install the development dependencies of the lock given as $1 and run WARDEN's checks. Runs inside the sandbox.
set -u
name="$1"; cd /work/src
cp /work/lock.$name.json package-lock.json
rm -rf node_modules dist
export HOME=/work/home-$name CI=1
npm ci --ignore-scripts --no-audit --no-fund > /work/$name.install.log 2>&1; echo "install rc=$?" > /work/$name.rc
node -p "'vite ' + require('./node_modules/vite/package.json').version + ', vitest ' + require('./node_modules/vitest/package.json').version + ', rolldown ' + require('./node_modules/rolldown/package.json').version" >> /work/$name.rc 2>&1
npm run -s typecheck > /work/$name.typecheck.log 2>&1; echo "typecheck rc=$?" >> /work/$name.rc
npm run -s build > /work/$name.build.log 2>&1; echo "build rc=$?" >> /work/$name.rc
npx vitest run > /work/$name.test.log 2>&1; echo "test rc=$?" >> /work/$name.rc
npm run -s test:redteam > /work/$name.redteam.log 2>&1; echo "redteam rc=$?" >> /work/$name.rc
date -u +%FT%TZ >> /work/$name.rc
