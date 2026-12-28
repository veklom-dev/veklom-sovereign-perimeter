# Veklom Sovereign Perimeter — Fresh-Machine Bootstrap (Windows PowerShell)
$ErrorActionPreference = "Stop"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Error "Node.js 20+ is required. Install it from https://nodejs.org or run: winget install OpenJS.NodeJS.LTS"
  exit 1
}

Write-Host "Node version: $(node -v)" -ForegroundColor Cyan
Write-Host "npm version:  $(npm -v)" -ForegroundColor Cyan

if (Test-Path "package-lock.json") {
  Write-Host "`n[1/5] Installing locked dependencies (npm ci)..." -ForegroundColor Cyan
  npm ci
} else {
  Write-Host "`n[1/5] Installing dependencies (npm install)..." -ForegroundColor Cyan
  npm install
}

Write-Host "`n[2/5] Running TypeScript typecheck..." -ForegroundColor Cyan
npm run lint

Write-Host "`n[3/5] Running full automated test suite..." -ForegroundColor Cyan
.\node_modules\.bin\tsx --test src/lib/protectiveDomeEngine.test.ts src/lib/rcpt1410Falsification.test.ts src/lib/rcpt1410Guard.test.ts src/lib/hardStopSlab.test.ts src/lib/perimeterEngine.test.ts src/lib/veklomCrypto.test.ts

Write-Host "`n[4/5] Running canonical CLI verification..." -ForegroundColor Cyan
npm run dome:cli -- verify

Write-Host "`n[5/5] Building production bundle..." -ForegroundColor Cyan
npm run build

Write-Host "`nBootstrap complete. Start the server with: npm run dev" -ForegroundColor Green
