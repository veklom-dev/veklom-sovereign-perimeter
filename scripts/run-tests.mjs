import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');
const srcDir = path.join(repoRoot, 'src');

function discoverTestFiles(dir, baseDir) {
  const results = [];
  if (!fs.existsSync(dir)) {
    return results;
  }
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name, 'en'));
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...discoverTestFiles(fullPath, baseDir));
    } else if (entry.isFile() && entry.name.endsWith('.test.ts')) {
      results.push(path.relative(baseDir, fullPath).split(path.sep).join('/'));
    }
  }
  return results;
}

const discovered = discoverTestFiles(srcDir, repoRoot);
if (discovered.length === 0) {
  process.stderr.write(`Error: No *.test.ts files discovered under ${srcDir}\n`);
  process.exit(1);
}

const tsxCli = path.join(repoRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs');
if (!fs.existsSync(tsxCli)) {
  process.stderr.write(`Error: tsx CLI not found at ${tsxCli}. Run npm ci first.\n`);
  process.exit(1);
}

process.stdout.write(
  `[run-tests] Discovered ${discovered.length} *.test.ts files under src/\n`,
);

const result = spawnSync(process.execPath, [tsxCli, '--test', ...discovered], {
  cwd: repoRoot,
  stdio: 'inherit',
  windowsHide: true,
});

if (result.error) {
  process.stderr.write(`[run-tests] Spawn error: ${result.error.message}\n`);
  process.exit(1);
}
if (result.signal) {
  process.stderr.write(`[run-tests] Terminated by signal: ${result.signal}\n`);
  process.exit(1);
}

process.exit(result.status ?? 1);
