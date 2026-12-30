'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const {
  cpuVendorText, normalizeVolume, computeMachineId, parseHardwareOutput, readLocalHardware,
  resolveHardwareReader, MachineFingerprintError,
} = require('../src/core/machine');

const ROOT = path.join(__dirname, '..');
const FIXTURE = {
  board: 'DEMO-BOARD-001', vendor: '6874754169746E65444D4163', volume: '1A2B3C4D',
  expected: 'cc0fef309e06c801a4d7f460c1b03441b0e68cffc00e63f7b37ecfdfab303a9c',
};

test('native reader output keeps the reference fingerprint, including empty or escaped board input', () => {
  const id = hardware => computeMachineId(parseHardwareOutput(JSON.stringify({
    board: hardware.board, vendor: hardware.vendor, volume: hardware.volume,
  })));
  assert.equal(id(FIXTURE).machineId, FIXTURE.expected);
  assert.equal(id({ board: '', vendor: FIXTURE.vendor, volume: FIXTURE.volume }).preimage,
    `|${FIXTURE.vendor}|${FIXTURE.volume}`);
  assert.equal(id({ board: '  DEMO-BOARD-"001"\\\n\u0001兔  ', vendor: FIXTURE.vendor, volume: FIXTURE.volume }).components.boardSerial,
    'DEMO-BOARD-"001"\\\n\u0001兔');
  assert.deepEqual(id(FIXTURE).components, {
    boardSerial: FIXTURE.board, cpuVendorText: FIXTURE.vendor, volumeSerial: FIXTURE.volume,
  });
  assert.deepEqual(parseHardwareOutput(JSON.stringify({ board: FIXTURE.board, vendor: '', volume: FIXTURE.volume })), {
    boardSerial: FIXTURE.board, cpuVendor: '', volumeSerial: FIXTURE.volume,
  });
  assert.deepEqual(parseHardwareOutput(JSON.stringify({ board: FIXTURE.board, vendor: FIXTURE.vendor, volume: '' })), {
    boardSerial: FIXTURE.board, cpuVendor: FIXTURE.vendor, volumeSerial: '',
  });
  const synthetic = { boardSerial: FIXTURE.board, cpuVendor: FIXTURE.vendor, volumeSerial: FIXTURE.volume };
  assert.equal(computeMachineId(parseHardwareOutput(JSON.stringify({
    board: 'DEMO-BOARD-001\r\n', vendor: FIXTURE.vendor, volume: FIXTURE.volume,
  }))).machineId, FIXTURE.expected, 'the reader trims the serial before reproducing the old fingerprint');
  assert.notEqual(computeMachineId({ ...synthetic, boardSerial: 'DEMO-BOARD-001\n' }).machineId,
    computeMachineId(synthetic).machineId, 'hashing itself remains byte-exact for unchanged inputs');
  assert.equal(computeMachineId({ ...synthetic, volumeSerial: '0x0000000a' }).components.volumeSerial, '0000000A');
  assert.equal(cpuVendorText('GenuineIntel'), '756E654749656E696C65746E');
  assert.equal(normalizeVolume('1a2b3c4d'), '1A2B3C4D');
});

test('native reader rejects malformed output and reports a missing input specifically', async () => {
  for (const invalid of [null, '', 'ROWS', '{}', '[]', 'null', '{"board":"x"}',
    '{"board":123,"vendor":"","volume":""}', '{"board":"x","vendor":"GARBAGE","volume":""}',
    '{"board":"x","vendor":"","volume":"abc"}', '{"board":"x","vendor":"","volume":"0000000A","extra":1}',
    `{"board":"${'x'.repeat(4097)}","vendor":"","volume":""}`, `${' '.repeat(32769)}{}`]) {
    await assert.rejects(readLocalHardware({
      platform: 'win32', readerPath: process.execPath,
      exec: (executable, args, options, callback) => callback(null, invalid),
    }), error => error instanceof MachineFingerprintError && error.code === 'MACHINE_READER_OUTPUT_INVALID', String(invalid));
  }
  for (const [message, code, field] of [
    ['{"board":"x","vendor":"","volume":"0000000A"}', 'MACHINE_CPU_VENDOR_MISSING', 'cpuVendor'],
    ['{"board":"x","vendor":"6874754169746E65444D4163","volume":""}', 'MACHINE_VOLUME_SERIAL_MISSING', 'volumeSerial'],
  ]) {
    await assert.rejects(readLocalHardware({
      platform: 'win32', readerPath: process.execPath,
      exec: (executable, args, options, callback) => callback(null, message),
    }), error => error instanceof MachineFingerprintError && error.code === code && error.field === field);
  }
  assert.throws(() => computeMachineId({ volumeSerial: FIXTURE.volume }),
    error => error.code === 'MACHINE_CPU_VENDOR_MISSING' && error.field === 'cpuVendor'
      && error.message === '未读取到本机 CPU 厂商标识，无法计算机器码。请更新硬件标识读取组件后重试。');
});

test('native reader fixes spawn failures and respects packaging location and timeout', async () => {
  const packageReader = path.join(os.tmpdir(), `svfic-test-missing-reader-${process.pid}.exe`);
  assert.equal(resolveHardwareReader(packageReader), path.join(ROOT, 'assets', 'native', 'svfic_hardware_reader.exe'));
  assert.equal(resolveHardwareReader(undefined), path.join(ROOT, 'assets', 'native', 'svfic_hardware_reader.exe'));
  await assert.rejects(readLocalHardware({ platform: 'linux', readerPath: process.execPath }), error => error.code === 'MACHINE_READER_UNSUPPORTED');
  await assert.rejects(readLocalHardware({ platform: 'win32', readerPath: '' }), error => error.code === 'MACHINE_READER_UNAVAILABLE');
  await assert.rejects(readLocalHardware({ platform: 'win32', readerPath: packageReader }), error => error.code === 'MACHINE_READER_UNAVAILABLE');
  for (const failure of [{ code: 'ENOENT' }, { code: 'EACCES' }]) {
    await assert.rejects(readLocalHardware({
      platform: 'win32', readerPath: process.execPath,
      exec: (executable, args, options, callback) => callback(failure),
    }), error => error.code === 'MACHINE_READER_UNAVAILABLE');
  }
  await assert.rejects(readLocalHardware({
    platform: 'win32', readerPath: process.execPath,
    exec: (executable, args, options, callback) => { assert.deepEqual(args, []); assert.equal(options.timeout, 12000); callback({ killed: true }); },
  }), error => error.code === 'MACHINE_READER_TIMEOUT');
  await assert.rejects(readLocalHardware({
    platform: 'win32', readerPath: process.execPath,
    exec: (executable, args, options, callback) => callback({ code: 1 }),
  }), error => error.code === 'MACHINE_READER_FAILED');
  const executable = path.join(ROOT, 'assets', 'native', 'svfic_hardware_reader.exe');
  const result = await readLocalHardware({ platform: 'win32', readerPath: executable });
  assert.match(result.machineId, /^[0-9a-f]{64}$/);
  assert.equal(result.components.cpuVendorText.length, 24);
  assert.match(result.components.volumeSerial, /^[0-9A-F]{8}$/);
  // Keep a smoke run on another PC visible as the actual reported fields, not
  // a fallback identifier. The serial is only checked through the combined ID.
  if (!result.components.cpuVendorText || !result.components.volumeSerial) {
    throw new Error(`native helper missing input: cpuVendorText=${result.components.cpuVendorText}, volumeSerial=${result.components.volumeSerial}`);
  }
});

test('compiled native helper reports its three formats and requires no PowerShell', () => {
  const reader = path.join(ROOT, 'assets', 'native', 'svfic_hardware_reader.exe');
  if (process.platform !== 'win32') return;
  const result = spawnSync(reader, [], { encoding: 'utf8', windowsHide: true, timeout: 12000 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
  const raw = JSON.parse(result.stdout);
  assert.deepEqual(Object.keys(raw).sort(), ['board', 'vendor', 'volume']);
  assert.ok(raw.board.length <= 4096 && /[\u0000-\uffff]*/.test(raw.board));
  assert.match(raw.vendor, /^[0-9A-F]{24}$/);
  assert.match(raw.volume, /^[0-9A-F]{8}$/);
  const pe = fs.readFileSync(reader);
  assert.equal(pe.subarray(0, 2).toString('ascii'), 'MZ');
  assert.equal(pe.readUInt16LE(pe.readUInt32LE(0x3c) + 4), 0x8664);
  const ascii = pe.toString('latin1');
  assert.equal(/powershell|\bwmic\.exe\b|\bwmi\b|win32_process/i.test(ascii), false, 'reader must not spawn WMI/PowerShell');
  assert.equal(ascii.includes('powershell.exe'), false);
});
