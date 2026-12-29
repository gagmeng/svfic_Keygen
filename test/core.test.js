'use strict';
// Dependency-free tests for canonical signing, key matching and machine fingerprint.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  normalizeInput, canonicalMessage, signLicense, verifyLicense, validCalendarDate, addDaysUTC,
} = require('../src/core/license');
const { publicKeyDetails, createKeyPair, inspectPrivateKey } = require('../src/core/keys');
const { targetPublicKeyPem, targetFingerprint } = require('../src/core/official-key');
const { computeMachineId, cpuVendorText, normalizeVolume } = require('../src/core/machine');
const {
  RUNTIME_KEY_BYTES, RUNTIME_KEY_RVA, runtimePublicKey, validateRuntimeLicense,
  resolveDefaultTarget, helperEnvironment, parseHelperLine, runtimeErrorMessage,
} = require('../src/core/runtime');
const path = require('node:path');
const workspace = path.resolve(__dirname, '..', '..');

const now = new Date('2026-12-28T08:00:00Z');
const sampleMachine = 'a'.repeat(64);
const secondMachine = 'b'.repeat(64);
let privateKeyPem;
let publicKeyPem;

test.before(() => {
  // Ephemeral keypair: all signing fixtures are randomized per test run.
  ({ publicKeyPem, privateKeyPem } = createKeyPair());
});

function baseInput(extra = {}) {
  return {
    licenseId: 'CERTA-2026-DEMO01',
    type: 'PRO',
    machineIds: [sampleMachine],
    issued: '2026-12-28',
    expires: '2027-12-28',
    ...extra,
  };
}

test('official public key matches the analysed SPKI SHA-256 fingerprint', () => {
  const details = publicKeyDetails(targetPublicKeyPem);
  assert.equal(details.fingerprint, targetFingerprint);
  assert.equal(details.bits, 2048);
  assert.equal(details.exponent, 65537);
});

test('runtime key export is exactly 451 SPKI bytes and pairs with the generated signer', () => {
  const copy = runtimePublicKey(privateKeyPem);
  assert.equal(Buffer.byteLength(copy.pem), RUNTIME_KEY_BYTES);
  assert.equal(copy.bits, 2048);
  assert.equal(copy.pem, publicKeyPem);
  assert.equal(copy.fingerprint, publicKeyDetails(publicKeyPem).fingerprint);
  assert.notEqual(copy.fingerprint, targetFingerprint);
  assert.throws(() => runtimePublicKey(privateKeyPem, publicKeyPem), error => error.code === 'RUNTIME_KEY_EMBEDDED');
});

test('runtime launcher rejects keys that cannot fill the RSA-2048 in-memory slot', () => {
  const larger = crypto.generateKeyPairSync('rsa', {
    modulusLength: 3072, publicExponent: 65537,
    publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  assert.throws(() => runtimePublicKey(larger.privateKey), error => error.code === 'RUNTIME_KEY_SIZE');
  assert.throws(() => runtimePublicKey('not a PEM key'), error => error.code === 'RUNTIME_KEY_INVALID');
});

test('runtime accepts only a valid, unexpired license signed by the loaded public key', () => {
  const signed = signLicense(baseInput(), privateKeyPem);
  const record = { text: signed.text };
  assert.equal(validateRuntimeLicense(record, publicKeyPem, now).code, 0);
  assert.throws(() => validateRuntimeLicense({ text: signed.text.replace('PRO', 'TEAM') }, publicKeyPem, now),
    error => error.code === 'RUNTIME_LICENSE_INVALID');
  const other = createKeyPair();
  assert.throws(() => validateRuntimeLicense(record, other.publicKeyPem, now),
    error => error.code === 'RUNTIME_LICENSE_INVALID');
  assert.throws(() => validateRuntimeLicense(record, publicKeyPem, new Date('2028-01-01T00:00:00Z')),
    error => error.code === 'RUNTIME_LICENSE_EXPIRED');
  assert.throws(() => validateRuntimeLicense(null, publicKeyPem, now), error => error.code === 'RUNTIME_LICENSE_MISSING');
});

test('runtime target discovery supports source, packaged workspace and an explicit override', () => {
  const present = () => true;
  const source = path.join(workspace, 'certa');
  const resourcesPath = path.join(workspace, 'certa', 'dist', 'win-unpacked', 'resources');
  assert.equal(resolveDefaultTarget({ isPackaged: false, appPath: source, exists: present }),
    path.join(workspace, 'svficV1.52', 'Svfic.exe'));
  assert.equal(resolveDefaultTarget({ isPackaged: true, resourcesPath, exists: present }),
    path.join(workspace, 'svficV1.52', 'Svfic.exe'));
  const external = path.join(workspace, 'portable', 'svfic', 'svfic.exe');
  assert.equal(resolveDefaultTarget({ isPackaged: true, resourcesPath, env: { SVFIC_TARGET_PATH: external }, exists: present }), external);
  assert.equal(resolveDefaultTarget({ isPackaged: false, appPath: source, env: { SVFIC_TARGET_PATH: external }, exists: () => false }), external);
});

test('runtime helper receives an isolated APPDATA and parsed startup receipt', () => {
  const original = { APPDATA: 'C:\\Users\\sample\\AppData\\Roaming', KEEP: 'value' };
  const session = path.join(workspace, 'certa', 'runtime', 'sessions', 'run-fixture');
  const env = helperEnvironment(original, session);
  assert.equal(env.APPDATA, path.join(session, 'appdata'));
  assert.equal(env.KEEP, 'value');
  assert.equal(original.APPDATA, 'C:\\Users\\sample\\AppData\\Roaming');
  assert.equal(RUNTIME_KEY_RVA, 0x1b9620);
  assert.deepEqual(parseHelperLine('noise\r\n{"ok":true,"pid":123,"changedBytes":338,"keyBytes":451,"keyRva":1807904}\r\n'),
    { ok: true, pid: 123, changedBytes: 338, keyBytes: 451, keyRva: 1807904 });
  assert.equal(parseHelperLine('not JSON'), null);
  assert.equal(parseHelperLine('{"ok":"yes"}'), null);
  assert.match(runtimeErrorMessage({ error: 'TARGET_HASH', win32: 0 }), /SHA-256/);
  assert.match(runtimeErrorMessage({ error: 'MEMORY_WRITE', win32: 5 }), /5/);
  assert.match(runtimeErrorMessage({ error: 'SOMETHING_NEW' }), /SOMETHING_NEW/);
});

test('normal canonical message matches the native verifier format', () => {
  const doc = {
    license_id: 'CERTA-2026-DEMO01', machine_id: sampleMachine,
    issued: '2026-12-28', expires: '2027-12-28', type: 'PRO',
  };
  assert.equal(canonicalMessage(doc), `CERTA-2026-DEMO01|${sampleMachine}|2026-12-28|2027-12-28|PRO`);
  const signed = signLicense(baseInput(), privateKeyPem);
  assert.equal(signed.canonical, canonicalMessage(doc));
  assert.equal(signed.license.dual, undefined);
  assert.ok(!('machine_id_2' in signed.license));
  assert.ok(JSON.parse(signed.text).signature.length > 300);
  assert.ok(!signed.text.includes('PRIVATE KEY'));
});

test('signature matches independent node crypto RSA-SHA256 PKCS1 v1.5', () => {
  const signed = signLicense(baseInput({ type: 'enterprise' }), privateKeyPem);
  assert.equal(signed.license.type, 'ENTERPRISE');
  const ok = crypto.verify('sha256', Buffer.from(signed.canonical), {
    key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_PADDING,
  }, Buffer.from(signed.license.signature, 'base64'));
  assert.equal(ok, true);
});

test('verification checks canonical signature, date, and machine binding', () => {
  const signed = signLicense(baseInput(), privateKeyPem);
  const valid = verifyLicense(signed.text, { publicKeyPem, machineId: sampleMachine, now });
  assert.equal(valid.valid, true);
  assert.equal(valid.code, 0);
  assert.deepEqual(valid.checks, { format: true, signature: true, machine: 'pass', period: 'pass' });
  const skipped = verifyLicense(signed.text, { publicKeyPem, now });
  assert.equal(skipped.valid, true);
  assert.equal(skipped.checks.machine, 'skipped');
  const wrongMachine = verifyLicense(signed.text, { publicKeyPem, machineId: secondMachine, now });
  assert.equal(wrongMachine.valid, false);
  assert.equal(wrongMachine.code, 3);
  assert.equal(wrongMachine.checks.signature, true);
  const old = verifyLicense(signed.text, { publicKeyPem, now: new Date('2028-01-01T00:00:00Z') });
  assert.equal(old.valid, false);
  assert.equal(old.code, 2);
});

test('expiry is inclusive at 23:59:59 UTC and expired at 23:59:59.001', () => {
  const signed = signLicense(baseInput({ expires: '2027-01-02' }), privateKeyPem);
  assert.equal(verifyLicense(signed.text, { publicKeyPem, now: new Date('2027-01-02T23:59:59.000Z') }).code, 0);
  assert.equal(verifyLicense(signed.text, { publicKeyPem, now: new Date('2027-01-02T23:59:59.001Z') }).code, 2);
});

test('dual license formats exactly with trailing true and accepts either device', () => {
  const input = baseInput({ machineIds: [sampleMachine, secondMachine] });
  const doc = normalizeInput(input);
  const signed = signLicense(input, privateKeyPem);
  assert.equal(signed.canonical,
    `CERTA-2026-DEMO01|${sampleMachine}|${secondMachine}|2026-12-28|2027-12-28|PRO|true`);
  assert.equal(signed.license.dual, true);
  assert.equal(signed.license.machine_id_2, secondMachine);
  assert.equal(doc.machineIds.length, 2);
  for (const machineId of [sampleMachine, secondMachine]) {
    const result = verifyLicense(signed.text, { publicKeyPem, machineId, now });
    assert.equal(result.valid, true);
    assert.equal(result.checks.machine, 'pass');
  }
  assert.equal(verifyLicense(signed.text, { publicKeyPem, machineId: 'c'.repeat(64), now }).code, 3);
  const parsed = JSON.parse(signed.text);
  parsed.dual = false;
  const mutated = verifyLicense(JSON.stringify(parsed), { publicKeyPem, now });
  assert.equal(mutated.code, 4);
  assert.equal(mutated.checks.signature, false);
});

test('tampering with any bound field invalidates signature', () => {
  const signed = signLicense(baseInput(), privateKeyPem);
  const original = JSON.parse(signed.text);
  for (const [key, value] of Object.entries({
    license_id: 'CERTA-2026-OTHER1', machine_id: secondMachine,
    issued: '2026-01-01', expires: '2098-01-01', type: 'ENTERPRISE',
  })) {
    const tampered = { ...original, [key]: value };
    const result = verifyLicense(JSON.stringify(tampered), { publicKeyPem, now });
    assert.equal(result.code, 4, `tamper ${key}`);
    assert.equal(result.checks.signature, false);
  }
});

test('wrong public key and random signature return code 4', () => {
  const signed = signLicense(baseInput(), privateKeyPem);
  const other = createKeyPair();
  assert.equal(verifyLicense(signed.text, { publicKeyPem: other.publicKeyPem, now }).code, 4);
  const parsed = JSON.parse(signed.text);
  parsed.signature = Buffer.alloc(256, 2).toString('base64');
  assert.equal(verifyLicense(JSON.stringify(parsed), { publicKeyPem, now }).code, 4);
  parsed.signature = '';
  assert.equal(verifyLicense(JSON.stringify(parsed), { publicKeyPem, now }).code, 4);
});

test('malformed documents are rejected with code 1', () => {
  for (const text of ['', 'not json', 'null', '[]', '{}',
    '{"license_id":"x","machine_id":"m","expires":"2099-01-01","signature":"s"']) {
    const result = verifyLicense(text, { publicKeyPem, now });
    assert.equal(result.code, 1, text);
    assert.equal(result.checks.format, false);
  }
});

test('input validation rejects bad IDs, dates, incomplete and equal fingerprints', () => {
  for (const [extra, code] of [
    [{ licenseId: 'bad id' }, 'INVALID_ID'], [{ licenseId: '' }, 'INVALID_ID'],
    [{ issued: '2026-02-30' }, 'INVALID_DATE'], [{ expires: 'not-a-date' }, 'INVALID_DATE'],
    [{ issued: '2028-01-01', expires: '2027-12-31' }, 'DATE_ORDER'],
    [{ machineIds: [] }, 'INVALID_MACHINE'], [{ machineIds: ['abc'] }, 'INVALID_MACHINE'],
    [{ machineIds: [sampleMachine, sampleMachine] }, 'DUPLICATE_MACHINE'],
    [{ type: 'bad type!' }, 'INVALID_TYPE'], [{ machineIds: [sampleMachine, secondMachine, 'c'.repeat(64)] }, 'INVALID_MACHINE'],
  ]) {
    assert.throws(() => signLicense(baseInput(extra), privateKeyPem), err => err.code === code);
  }
});

test('machine fingerprint helper hashes the canonical synthetic fixture preimage', () => {
  assert.equal(cpuVendorText('AuthenticAMD'), '6874754169746E65444D4163');
  // CPUID returns EBX="Genu", EDX="ineI", ECX="ntel": three little-endian 32-bit words.
  assert.equal(cpuVendorText('GenuineIntel'), '756E654749656E696C65746E');
  assert.equal(normalizeVolume('1a2b3c4d'), '1A2B3C4D');
  const result = computeMachineId({ boardSerial: 'DEMO-BOARD-001', cpuVendor: 'AuthenticAMD', volumeSerial: '1A2B3C4D' });
  assert.equal(result.preimage, 'DEMO-BOARD-001|6874754169746E65444D4163|1A2B3C4D');
  assert.equal(result.machineId, 'cc0fef309e06c801a4d7f460c1b03441b0e68cffc00e63f7b37ecfdfab303a9c');
});

test('calendar and expiry fixture dates do not drift', () => {
  assert.equal(validCalendarDate('2028-02-29'), true);
  assert.equal(validCalendarDate('2027-02-29'), false);
  assert.equal(addDaysUTC('2026-12-28', 365), '2027-12-28');
  // The range includes leap day 2028-02-29, so three calendar years ends a day earlier.
  assert.equal(addDaysUTC('2027-12-28', 1095), '2030-12-27');
  assert.equal(addDaysUTC('2027-12-28', 1096), '2030-12-28');
  assert.equal(addDaysUTC('2026-12-28', 1095), '2029-12-27');
});

test('ephemeral test private key PEM is exportable with unchanged public match', () => {
  const inspected = inspectPrivateKey(privateKeyPem);
  assert.equal(inspected.publicInfo.fingerprint, publicKeyDetails(publicKeyPem).fingerprint);
  assert.equal(inspected.bits, 2048);
  assert.throws(() => inspectPrivateKey('not a pem'));
});

test('optional cross-implementation check with the matching private key supplied out of band', { skip: !process.env.CERTA_TARGET_PRIVATE_KEY }, () => {
  const pem = require('node:fs').readFileSync(process.env.CERTA_TARGET_PRIVATE_KEY, 'utf8');
  assert.equal(inspectPrivateKey(pem).publicInfo.fingerprint, targetFingerprint);
  const signed = signLicense(baseInput(), pem);
  assert.equal(verifyLicense(signed.text, { publicKeyPem: targetPublicKeyPem, machineId: sampleMachine, now }).valid, true);
});
