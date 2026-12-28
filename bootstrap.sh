#!/usr/bin/env bash
set -euo pipefail

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js 20+ is required. Install it from https://nodejs.org" >&2
  exit 1
fi

echo "Node version: $(node -v)"
echo "npm version:  $(npm -v)"

if [ -f "package-lock.json" ]; then
  echo ""
  echo "[1/5] Installing locked dependencies (npm ci)..."
  npm ci
else
  echo ""
  echo "[1/5] Installing dependencies (npm install)..."
  npm install
fi

echo ""
echo "[2/5] Running TypeScript typecheck..."
npm run lint

echo ""
echo "[3/5] Running full automated test suite..."
./node_modules/.bin/tsx --test \
  src/lib/protectiveDomeEngine.test.ts \
  src/lib/rcpt1410Falsification.test.ts \
  src/lib/rcpt1410Guard.test.ts \
  src/lib/hardStopSlab.test.ts \
  src/lib/perimeterEngine.test.ts \
  src/lib/veklomCrypto.test.ts

echo ""
echo "[4/5] Running canonical CLI verification..."
npm run dome:cli -- verify

echo ""
echo "[5/5] Building production bundle..."
npm run build

echo ""
echo "Bootstrap complete. Start the server with: npm run dev"
