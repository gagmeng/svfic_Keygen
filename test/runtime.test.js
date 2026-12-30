'use strict';

// Integration tests for the real x64 launcher. The negative tests run on every
// supported host; the native sample test only runs when the original sample is
// present. svfic's own profile and the user's Svfic APPDATA are never modified.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { RuntimeLauncher } = require('../src/runtime');
const {
  HELPER_FILENAME, runtimePublicKey, validateRuntimeLicense, parseHelperLine,
} = require('../src/core/runtime');
const { signLicense } = require('../src/core/license');
const { createKeyPair } = require('../src/core/keys');

const ROOT = path.join(__dirname, '..');
const HELPER = path.join(ROOT, 'assets', 'native', HELPER_FILENAME);
const ORIGINAL = path.resolve(ROOT, '..', 'svficV1.52', 'Svfic.exe');
const ORIGINAL_TREE = path.dirname(ORIGINAL);
const canRunSample = process.platform === 'win32' && process.arch === 'x64' &&
  fs.existsSync(ORIGINAL) && fs.existsSync(HELPER);

function profile() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'certa-runtime-test-'));
}

function pristineCopy(root) {
  const target = path.join(root, 'pristine-svfic');
  fs.cpSync(ORIGINAL_TREE, target, {
    recursive: true, errorOnExist: true, force: false,
    filter: source => {
      const relative = path.relative(ORIGINAL_TREE, source);
      return relative === '' || !/^(?:\.certa(?:\\|$)|version\.dll$|\.certa-resident-)/i.test(relative);
    },
  });
  return path.join(target, 'Svfic.exe');
}

function fixture() {
  const pair = createKeyPair();
  const signed = signLicense({
    licenseId: 'CERTA-RUNTIME-TEST', machineIds: ['a'.repeat(64)],
    issued: '2026-12-28', expires: '2099-12-31', type: 'PRO',
  }, pair.privateKeyPem);
  const key = runtimePublicKey(pair.privateKeyPem);
  validateRuntimeLicense({ text: signed.text }, key.pem, new Date('2026-12-28T12:00:00Z'));
  return { key, signed };
}

test('launcher checks missing helper, target and license before spawning anything', async t => {
  const directory = profile();
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const { key, signed } = fixture();
  const launcher = new RuntimeLauncher({ userData: directory, helperPath: path.join(directory, 'missing.exe') });
  const input = { licenseText: signed.text, publicKeyPem: key.pem, targetPath: path.join(directory, 'nope.exe') };
  await assert.rejects(launcher.launch(input), error => error.code === 'RUNTIME_HELPER_MISSING');
  const realHelper = new RuntimeLauncher({ userData: directory, helperPath: HELPER });
  await assert.rejects(realHelper.launch(input), error => error.code === 'RUNTIME_TARGET_MISSING');
  await assert.rejects(realHelper.launch({ ...input, licenseText: '' }), error => error.code === 'RUNTIME_LICENSE_MISSING');
  assert.equal(realHelper.child, null);
  assert.equal(realHelper.snapshot().phase, 'idle');
});

test('helper rejects an arbitrary executable without leaving a process or a staged license', {
  skip: process.platform !== 'win32' || !fs.existsSync(HELPER), timeout: 15000,
}, async t => {
  const directory = profile();
  const sample = path.join(directory, 'not-svfic.exe');
  fs.writeFileSync(sample, 'not the hash-bound sample');
  const launcher = new RuntimeLauncher({ userData: directory, helperPath: HELPER });
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const { key, signed } = fixture();
  await assert.rejects(launcher.launch({
    licenseText: signed.text, publicKeyPem: key.pem, targetPath: sample,
    recordId: 'test-record', licenseId: 'CERTA-RUNTIME-TEST',
  }), error => error.code === 'TARGET_HASH');
  assert.equal(launcher.snapshot().phase, 'failed');
  assert.equal(launcher.child, null);
  assert.equal(launcher.sessionDirectory, null);
  assert.deepEqual(fs.readdirSync(path.join(directory, 'runtime', 'sessions')), []);
});

test('original Svfic starts from an isolated APPDATA and cleans up when closed', {
  skip: !canRunSample, timeout: 40000,
}, async t => {
  const directory = profile();
  const launcher = new RuntimeLauncher({ userData: directory, helperPath: HELPER });
  const { key, signed } = fixture();
  const fingerprint = 'd'.repeat(64);
  const realTrial = process.env.APPDATA && path.join(process.env.APPDATA, 'svfic', 'trial.json');
  const before = realTrial && fs.existsSync(realTrial)
    ? crypto.createHash('sha256').update(fs.readFileSync(realTrial)).digest('hex') : null;
  t.after(async () => {
    try { await launcher.stop(); } catch { /* best-effort teardown on a failed assertion */ }
    fs.rmSync(directory, { recursive: true, force: true });
  });
  const receipt = await launcher.launch({
    // A user's sample tree may already carry the resident adapter. Only launch
    // a clean copy so this isolated runtime test cannot refresh that state.
    licenseText: signed.text, publicKeyPem: key.pem, targetPath: pristineCopy(directory),
    recordId: 'test-record', licenseId: 'CERTA-RUNTIME-TEST',
    fingerprint,
  });
  assert.equal(receipt.phase, 'running');
  assert.equal(receipt.fingerprint, fingerprint);
  assert.equal(launcher.snapshot().fingerprint, fingerprint, '状态轮询应能取回本次运行时公钥的指纹');
  assert.equal(Number.isSafeInteger(receipt.pid) && receipt.pid > 0, true);
  assert.equal(receipt.keyBytes, 451);
  assert.equal(receipt.keyRva, 0x1b9620);
  assert.ok(receipt.changedBytes > 0 && receipt.changedBytes <= 451);
  const staged = path.join(launcher.sessionDirectory, 'appdata', 'svfic', 'license.json');
  assert.equal(fs.readFileSync(staged, 'utf8'), signed.text);
  assert.equal(parseHelperLine(JSON.stringify({ ok: true, pid: receipt.pid })).pid, receipt.pid);
  assert.equal(parseHelperLine(JSON.stringify({ ok: false, error: 'INPUT_SIZE' })).error, 'INPUT_SIZE');
  const original = fs.readFileSync(ORIGINAL);
  assert.equal(crypto.createHash('sha256').update(original).digest('hex'),
    '9846daa69521a5a4377419387158390817e01ed3c451a5beb1765103a3b85c5c');
  await assert.rejects(launcher.launch({
    licenseText: signed.text, publicKeyPem: key.pem, targetPath: receipt.executablePath,
  }), error => error.code === 'RUNTIME_BUSY');
  const ended = await launcher.stop();
  assert.equal(ended.phase, 'exited');
  assert.equal(ended.fingerprint, fingerprint, '关闭记录应保留实际使用的公钥指纹');
  assert.equal(ended.stopped, true);
  assert.equal(ended.pid, receipt.pid);
  assert.equal(fs.existsSync(staged), false);
  assert.equal(launcher.sessionDirectory, null);
  if (realTrial && fs.existsSync(realTrial)) {
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(realTrial)).digest('hex'), before);
  }
});
