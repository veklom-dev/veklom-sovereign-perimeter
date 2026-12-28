import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VeklomRuntimeManager } from './runtimeManager';

test('runtimeManager: ledger retains and verifies all blocks past 120 (125/125)', () => {
  const prevCwd = process.cwd();
  const prevKey = process.env.VEKLOM_MASTER_KEY;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-ledger-125-'));
  process.chdir(dir);
  process.env.VEKLOM_MASTER_KEY = 'ledger-test-key-125';

  let mgr: VeklomRuntimeManager | undefined;
  try {
    mgr = new VeklomRuntimeManager();
    const initialCount = mgr.vault.getState().blocks.length;
    const toAdd = 125 - initialCount;
    for (let i = 0; i < toAdd; i += 1) {
      mgr.notarizeBlock({
        eventType: 'PERIMETER_DEPLOYED',
        summary: `Regression block #${i + 1}`,
        deltaConsequenceUsd: 0,
      });
    }

    const blocks = mgr.vault.getState().blocks;
    assert.ok(blocks.length >= 125, `Expected >=125 retained blocks, got ${blocks.length}`);

    for (const b of blocks) {
      const check = mgr.verifyBlockOffline(b.blockNumber);
      assert.equal(check.overallValid, true, `Block #${b.blockNumber} failed verification`);
    }
  } finally {
    process.chdir(prevCwd);
    if (prevKey === undefined) delete process.env.VEKLOM_MASTER_KEY;
    else process.env.VEKLOM_MASTER_KEY = prevKey;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
