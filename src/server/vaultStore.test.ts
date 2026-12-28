import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EncryptedVaultStore } from './vaultStore';

async function withTempVault(fn: (dir: string, vaultPath: string) => void) {
  const prevCwd = process.cwd();
  const prevKey = process.env.VEKLOM_MASTER_KEY;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-vault-test-'));
  const vaultPath = path.join(dir, 'data', 'veklom-vault.enc.json');
  process.chdir(dir);
  try {
    fn(dir, vaultPath);
  } finally {
    process.chdir(prevCwd);
    if (prevKey === undefined) delete process.env.VEKLOM_MASTER_KEY;
    else process.env.VEKLOM_MASTER_KEY = prevKey;
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('vaultStore: missing master key refuses to overwrite existing vault', async () => {
  await withTempVault((_dir, vaultPath) => {
    process.env.VEKLOM_MASTER_KEY = 'correct-key-123';
    const v1 = new EncryptedVaultStore();
    v1.getState().epoch = 77;
    v1.persist();
    const original = fs.readFileSync(vaultPath, 'utf8');

    delete process.env.VEKLOM_MASTER_KEY;
    assert.throws(() => new EncryptedVaultStore(), /VAULT_LOAD_REFUSED_MISSING_KEY/);
    assert.equal(fs.readFileSync(vaultPath, 'utf8'), original, 'Original vault bytes must be preserved');
  });
});

test('vaultStore: wrong master key and malformed vault preserve original file', async () => {
  await withTempVault((_dir, vaultPath) => {
    process.env.VEKLOM_MASTER_KEY = 'correct-key-123';
    new EncryptedVaultStore();
    const original = fs.readFileSync(vaultPath, 'utf8');

    process.env.VEKLOM_MASTER_KEY = 'wrong-key-999';
    assert.throws(() => new EncryptedVaultStore(), /VAULT_LOAD_FAILED_PRESERVED/);
    assert.equal(fs.readFileSync(vaultPath, 'utf8'), original, 'Original vault bytes must be preserved on wrong key');

    const corrupt = '{not-valid-json';
    fs.writeFileSync(vaultPath, corrupt, 'utf8');
    process.env.VEKLOM_MASTER_KEY = 'correct-key-123';
    assert.throws(() => new EncryptedVaultStore(), /VAULT_LOAD_FAILED_PRESERVED/);
    assert.equal(fs.readFileSync(vaultPath, 'utf8'), corrupt, 'Malformed file must be preserved for forensics');
  });
});

test('vaultStore: stale writer is rejected and cannot reverse committed epoch', async () => {
  await withTempVault(() => {
    process.env.VEKLOM_MASTER_KEY = 'correct-key-123';
    const writerA = new EncryptedVaultStore();
    const writerB = new EncryptedVaultStore();

    writerA.getState().epoch = 43;
    writerA.persist();

    writerB.getState().epoch = 42;
    assert.throws(() => writerB.persist(), /VAULT_STALE_WRITE_REJECTED/);

    const reopened = new EncryptedVaultStore();
    assert.equal(reopened.getState().epoch, 43, 'Committed epoch 43 must never revert to 42');
  });
});

test('vaultStore: overlapping writer is rejected when exclusive lockfile is held', async () => {
  await withTempVault((_dir, vaultPath) => {
    process.env.VEKLOM_MASTER_KEY = 'correct-key-123';
    const writer = new EncryptedVaultStore();
    writer.getState().epoch = 50;
    writer.persist();

    const lockPath = `${vaultPath}.lock`;
    fs.writeFileSync(lockPath, `${process.pid}:0`, 'utf8');
    try {
      writer.getState().epoch = 49;
      assert.throws(() => writer.persist(), /VAULT_LOCK_CONTENTION/);
    } finally {
      fs.unlinkSync(lockPath);
    }

    const reopened = new EncryptedVaultStore();
    assert.equal(reopened.getState().epoch, 50, 'Locked write must not overwrite committed epoch 50');
  });
});

test('vaultStore: orphaned lockfile from dead PID is reclaimed and stale temp file cleaned up', async () => {
  await withTempVault((_dir, vaultPath) => {
    process.env.VEKLOM_MASTER_KEY = 'correct-key-123';
    const writer = new EncryptedVaultStore();
    writer.getState().epoch = 60;
    writer.persist();

    const lockPath = `${vaultPath}.lock`;
    const orphanTmp = `${vaultPath}.tmp.999999.12345`;
    fs.writeFileSync(lockPath, '999999:0', 'utf8');
    fs.writeFileSync(orphanTmp, 'partial', 'utf8');

    writer.getState().epoch = 61;
    writer.persist();

    assert.equal(fs.existsSync(lockPath), false, 'Lockfile should be released after persist');
    assert.equal(fs.existsSync(orphanTmp), false, 'Orphaned temp file should be cleaned up');
    assert.equal(new EncryptedVaultStore().getState().epoch, 61);
  });
});
