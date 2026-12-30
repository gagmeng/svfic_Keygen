'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = fs.promises;
const os = require('node:os');
const path = require('node:path');
const { createKeyPair } = require('../src/core/keys');
const { signLicense } = require('../src/core/license');
const { targetPublicKeyPem, targetFingerprint } = require('../src/core/official-key');
const { runtimePublicKey } = require('../src/core/runtime');
const { DeployError, validatePublicKey, isSupportedExecutableHash, isSupportedDllHash, PUBLIC_KEY_LENGTH } = require('../src/deploy');
const resident = require('../src/resident');

const ROOT = path.join(__dirname, '..');
const ORIGINAL = path.resolve(ROOT, '..', 'svficV1.52');
const fixtureAvailable = fs.existsSync(path.join(ORIGINAL, 'Svfic.exe')) && fs.existsSync(path.join(ORIGINAL, 'svfrt.dll'));
const SHA = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

test('resident contract: exact adapter/version digests and canonical self-signed public key', () => {
  const asset = fs.readFileSync(path.join(ROOT, 'assets', 'native', 'svfic_resident_adapter.dll'));
  assert.equal(SHA(asset), resident.ADAPTER_SHA256);
  assert.equal(resident.ADAPTER_API, 2);
  assert.equal(isSupportedExecutableHash(resident.SOURCE_EXE_SHA256), true);
  assert.equal(isSupportedDllHash(resident.SOURCE_DLL_SHA256), true);
  assert.equal(isSupportedDllHash(resident.SOURCE_DLL_SHA256.toUpperCase()), true);
  assert.equal(isSupportedExecutableHash('0'.repeat(64)), false);
  assert.equal(isSupportedDllHash(null), false);
  const pair = createKeyPair();
  const key = validatePublicKey(pair.publicKeyPem);
  assert.equal(key.pem, pair.publicKeyPem);
  assert.equal(Buffer.byteLength(key.pem), PUBLIC_KEY_LENGTH);
  assert.equal(key.bits, 2048);
  assert.equal(key.pem, runtimePublicKey(pair.privateKeyPem).pem);
  assert.equal(key.fingerprint, SHA(crypto.createPublicKey(pair.publicKeyPem).export({ type: 'spki', format: 'der' })));
  assert.throws(() => validatePublicKey(pair.privateKeyPem), error => error.code === 'PUBLIC_KEY_INVALID');
  assert.throws(() => validatePublicKey(pair.publicKeyPem.replace(/\n/g, '\r\n')), error => error.code === 'PUBLIC_KEY_FORMAT');
  assert.throws(() => validatePublicKey(targetPublicKeyPem), error => error instanceof DeployError && error.code === 'PUBLIC_KEY_EMBEDDED');
  const threeK = crypto.generateKeyPairSync('rsa', {
    modulusLength: 3072, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  assert.throws(() => validatePublicKey(threeK.publicKey), error => error.code === 'PUBLIC_KEY_SIZE');
  assert.equal(validatePublicKey(pair.publicKeyPem).fingerprint === targetFingerprint, false);
});

test('installer pure validation: accepts signed licenses for the provided machine only; rejects bad inputs before commit', async () => {
  const pair = createKeyPair();
  const other = createKeyPair();
  const key = runtimePublicKey(pair.privateKeyPem);
  const machineId = 'a'.repeat(64);
  const now = new Date('2026-12-29T08:00:00Z');
  const signed = signLicense({ licenseId: 'RESIDENT-UNIT-1', type: 'PRO', issued: '2026-12-29', expires: '2027-12-29', machineIds: [machineId] }, pair.privateKeyPem);
  const license = resident.validateLicense(signed.text, key, { now, machineId });
  assert.equal(license.licenseId, 'RESIDENT-UNIT-1');
  assert.equal(license.dual, false);
  assert.equal(resident.validateLicense(signed.text, key, { now }).licenseId, 'RESIDENT-UNIT-1');
  assert.throws(() => resident.validateLicense(signed.text, key, { now, machineId: 'b'.repeat(64) }), error => error.code === 'LICENSE_MACHINE_MISMATCH');
  assert.throws(() => resident.validateLicense(signed.text.replace('PRO', 'TEAM'), key, { now }), error => error.code === 'LICENSE_SIGNATURE_INVALID');
  assert.throws(() => resident.validateLicense(signed.text, runtimePublicKey(other.privateKeyPem), { now }), error => error.code === 'LICENSE_SIGNATURE_INVALID');
  assert.throws(() => resident.validateLicense(signed.text, key, { now: new Date('2028-01-01T00:00:00Z') }), error => error.code === 'LICENSE_EXPIRED');
  assert.throws(() => resident.validateLicense('{}', key, { now }), error => error.code === 'LICENSE_INVALID');
  assert.throws(() => resident.validateLicense('', key, { now }), error => error.code === 'LICENSE_INVALID');
  // No source exists here: validation must not have created it, even a staging directory.
  const missing = path.join(os.tmpdir(), 'certa-does-not-exist-' + crypto.randomUUID());
  await assert.rejects(resident.inspectSource(missing), error => error.code === 'SOURCE_MISSING');
  assert.equal(fs.existsSync(missing), false);
  await assert.rejects(resident.installInPlace({ sourceDirectory: missing, publicKeyPem: key.pem, licenseText: signed.text }, { now, machineId }), error => error.code === 'SOURCE_MISSING');
  assert.equal(fs.existsSync(missing), false);
});

test('read-only inspection verifies both original hashes and rejects an unsupported executable without writing', { skip: !fixtureAvailable }, async () => {
  const info = await resident.inspectSource(ORIGINAL);
  assert.equal(info.executableSha256, resident.SOURCE_EXE_SHA256);
  assert.equal(info.dllSha256, resident.SOURCE_DLL_SHA256);
  // The adjacent sample can already carry its own deployment; inspection must
  // recognize that state without adding to or updating it.
  const alreadyDeployed = fs.existsSync(path.join(info.sourceDirectory, '.certa', 'install.json'))
    && fs.existsSync(info.adapterPath);
  assert.equal(info.installed, alreadyDeployed);
  assert.equal(info.adapterCompatible, alreadyDeployed);
  assert.equal(info.adapterPath, path.join(info.sourceDirectory, 'version.dll'));
  assert.equal(info.licensePath, path.join(info.sourceDirectory, '.certa', 'Roaming', 'svfic', 'license.json'));
  assert.equal(info.statusPath, path.join(info.sourceDirectory, '.certa', 'status.json'));
  const sourceEntries = fs.readdirSync(info.sourceDirectory);
  const rootState = sourceEntries.filter(name => name === '.certa' || name === 'version.dll');
  const before = fs.statSync(info.stateDirectory, { throwIfNoEntry: false });
  await resident.inspectSource(ORIGINAL);
  const after = fs.statSync(info.stateDirectory, { throwIfNoEntry: false });
  if (before && after) {
    assert.equal(after.mtimeMs, before.mtimeMs, 'inspection leaves any pre-existing private state untouched');
  } else {
    assert.equal(rootState.length, 0, 'inspection creates no adapter or private state');
  }
  assert.equal(fs.existsSync(info.adapterPath), rootState.includes('version.dll'), 'inspection creates no version.dll');
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), 'certa-resident-invalid-'));
  try {
    const fake = path.join(root, 'wrong');
    await fsp.mkdir(fake);
    await fsp.writeFile(path.join(fake, 'Svfic.exe'), 'not the original');
    await fsp.writeFile(path.join(fake, 'svfrt.dll'), 'not the original');
    await assert.rejects(resident.inspectSource(fake), error => error.code === 'UNSUPPORTED_SOURCE_EXE');
    assert.deepEqual(await fsp.readdir(fake), ['Svfic.exe', 'svfrt.dll']);
    await assert.rejects(resident.inspectSource(path.join(root, 'absent')), error => error.code === 'SOURCE_MISSING');
    assert.equal(await fsp.readFile(path.join(fake, 'Svfic.exe'), 'utf8'), 'not the original');
  } finally { await fsp.rm(root, { recursive: true, force: true }); }
});
