# Veklom Sovereign Perimeter — Fresh-Machine Setup Guide

This guide assumes a **brand-new computer** with nothing pre-configured.

## 1. Prerequisites
- **Node.js 20 LTS or newer** (includes `npm`). Check with:
  ```bash
  node -v
  npm -v
  ```
  If missing, install from https://nodejs.org (or on Windows: `winget install OpenJS.NodeJS.LTS`).

## 2. One-Command Bootstrap (Recommended)

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1
```

**macOS / Linux:**
```bash
chmod +x ./bootstrap.sh
./bootstrap.sh
```

Both scripts will automatically:
1. Verify Node.js and `npm` are installed.
2. Install exact locked dependencies (`npm ci` using `package-lock.json`, falling back to `npm install`).
3. Run TypeScript typecheck (`npm run lint`).
4. Run all 28 automated tests across all 6 suites.
5. Run the canonical CLI check (`npm run dome:cli -- verify`).
6. Build the production bundle (`npm run build`).

## 3. Run the Application Locally

```bash
npm run dev
```
Then open `http://localhost:8400` (override with `PORT=<port>`) and select the **Dome** tab.  
Cross-Origin Isolation headers (`COOP: same-origin` and `COEP: require-corp`) are automatically enabled by both `server.ts` and `vite.config.ts` so `SharedArrayBuffer` works out of the box.

## 4. Environment Variables (Optional)
If configuring custom secrets or API keys, copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
No API keys are required to run the 5-Plane policy engine, RCPT-1410 LUT guard, CLI, unit tests, or Dome console.

## 5. Companion Documentation
- **Non-Confidential Partner Brief:** `PARTNER_BRIEF_NON_CONFIDENTIAL.md`
- **Honest Verification Scorecard:** `ASSURANCE_SCORECARD.md`
