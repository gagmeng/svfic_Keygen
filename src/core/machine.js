'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');

const HARDWARE_READER = 'svfic_hardware_reader.exe';

class MachineFingerprintError extends Error {
  constructor(message, code, field) {
    super(message);
    this.name = 'MachineFingerprintError';
    this.code = code;
    if (field) this.field = field;
  }
}

/**
 * cpuVendorText reproduces the 12-byte CPUID leaf-0 vendor string formatted as
 * three 32-bit upper-case hex values in EBX, EDX, ECX order.
 */
function cpuVendorText(vendor) {
  const bytes = Buffer.from(String(vendor || ''), 'ascii');
  if (bytes.length !== 12) return '';
  const chunks = [bytes.subarray(0, 4), bytes.subarray(4, 8), bytes.subarray(8, 12)];
  return chunks.map(chunk => Buffer.from(chunk).reverse().toString('hex').toUpperCase()).join('');
}

function normalizeVolume(value) {
  const clean = String(value || '').replace(/^0x/i, '').replace(/[^a-fA-F0-9]/g, '');
  if (!clean) return '';
  return clean.slice(-8).toUpperCase().padStart(8, '0');
}

function computeMachineId({ boardSerial = '', cpuVendor = '', volumeSerial = '' }) {
  const vendorText = /^[a-fA-F0-9]{24}$/.test(cpuVendor)
    ? cpuVendor.toUpperCase()
    : cpuVendorText(cpuVendor);
  if (!vendorText) {
    throw new MachineFingerprintError(
      '未读取到本机 CPU 厂商标识，无法计算机器码。请更新硬件标识读取组件后重试。',
      'MACHINE_CPU_VENDOR_MISSING', 'cpuVendor',
    );
  }
  const volume = normalizeVolume(volumeSerial);
  if (!volume) {
    throw new MachineFingerprintError(
      '未读取到系统 C 盘卷序列号，无法计算机器码。请确认系统盘可访问后重试。',
      'MACHINE_VOLUME_SERIAL_MISSING', 'volumeSerial',
    );
  }
  const preimage = `${boardSerial}|${vendorText}|${volume}`;
  return {
    machineId: crypto.createHash('sha256').update(preimage, 'utf8').digest('hex'),
    preimage,
    components: { boardSerial, cpuVendorText: vendorText, volumeSerial: volume },
  };
}

/**
 * Prefer the native helper beside the packaged Electron resources. During
 * source runs, process.resourcesPath points into Electron's own runtime, so
 * no helper is there and the repository assets directory is used instead.
 */
function resolveHardwareReader(resourcesPath = process.resourcesPath) {
  const candidates = [
    resourcesPath && path.join(resourcesPath, 'native', HARDWARE_READER),
    path.join(__dirname, '..', '..', 'assets', 'native', HARDWARE_READER),
  ].filter(Boolean);
  return candidates.find(file => {
    try {
      return fs.statSync(file).isFile();
    } catch {
      return false;
    }
  }) || '';
}

/**
 * Accept only the fixed-shape response from the bundled direct reader.
 * SMBIOS may legitimately have no baseboard serial, so an empty board string
 * is valid. CPUID and the C: volume serial are required; absent fields flow
 * to computeMachineId for a field-specific error, not a generic parse error.
 */
function parseHardwareOutput(stdout) {
  const invalid = () => new MachineFingerprintError(
    '本机硬件读取组件返回了无法识别的数据，请重新安装工作台。',
    'MACHINE_READER_OUTPUT_INVALID',
  );
  let raw;
  try {
    raw = JSON.parse(String(stdout || '').trim());
  } catch {
    throw invalid();
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).length !== 3
    || typeof raw.board !== 'string' || typeof raw.vendor !== 'string' || typeof raw.volume !== 'string') {
    throw invalid();
  }
  // The direct reader bounds the serial at 4096 bytes before escaping it.
  if (raw.board.length > 4096 || (raw.vendor && !/^[0-9A-F]{24}$/.test(raw.vendor))
    || (raw.volume && !/^[0-9A-F]{8}$/.test(raw.volume))) {
    throw invalid();
  }
  return { boardSerial: raw.board.trim(), cpuVendor: raw.vendor, volumeSerial: raw.volume };
}

/**
 * Read hardware fields directly through the bundled helper, not PowerShell,
 * CIM/WMI, or a registry search. The hardware hash formula is unchanged.
 */
function readLocalHardware({ exec = execFile, readerPath, resourcesPath, platform = process.platform } = {}) {
  if (platform !== 'win32') {
    return Promise.reject(new MachineFingerprintError(
      '本机指纹读取目前支持 Windows。', 'MACHINE_READER_UNSUPPORTED',
    ));
  }
  const executable = readerPath === undefined ? resolveHardwareReader(resourcesPath) : readerPath;
  if (!executable) {
    return Promise.reject(new MachineFingerprintError(
      '缺少本机硬件读取组件，请重新安装工作台。', 'MACHINE_READER_UNAVAILABLE',
    ));
  }
  return new Promise(resolve => {
    const done = (error, stdout) => {
      if (error) {
        if (error.code === 'ENOENT' || error.code === 'EACCES') {
          resolve({ error: new MachineFingerprintError(
            '未能启动本机硬件读取组件，请重新安装工作台。', 'MACHINE_READER_UNAVAILABLE',
          ) });
        } else if (error.killed || error.code === 'ETIMEDOUT') {
          resolve({ error: new MachineFingerprintError(
            '读取本机硬件标识超时，请重试。', 'MACHINE_READER_TIMEOUT',
          ) });
        } else {
          resolve({ error: new MachineFingerprintError(
            '本机硬件读取组件运行失败，请重试或重新安装工作台。', 'MACHINE_READER_FAILED',
          ) });
        }
        return;
      }
      try {
        resolve({ result: computeMachineId(parseHardwareOutput(stdout)) });
      } catch (cause) {
        resolve({ error: cause });
      }
    };
    try {
      exec(
        executable,
        [],
        { windowsHide: true, timeout: 12000, maxBuffer: 32 * 1024, encoding: 'utf8' },
        done,
      );
    } catch {
      resolve({ error: new MachineFingerprintError(
        '未能启动本机硬件读取组件，请重新安装工作台。', 'MACHINE_READER_UNAVAILABLE',
      ) });
    }
  }).then(outcome => {
    if (outcome.error) throw outcome.error;
    return outcome.result;
  });
}

module.exports = {
  HARDWARE_READER,
  MachineFingerprintError,
  cpuVendorText,
  normalizeVolume,
  computeMachineId,
  resolveHardwareReader,
  parseHardwareOutput,
  readLocalHardware,
};
