'use strict';

const crypto = require('node:crypto');
const { execFile } = require('node:child_process');

/**
 * cpuVendorText reproduces the 12-byte CPUID leaf-0 vendor string formatted as
 * three 32-bit upper-case hex values in EBX, EDX, ECX order.
 */
function cpuVendorText(vendor) {
  const bytes = Buffer.from(String(vendor || ''), 'ascii');
  if (bytes.length < 12) return '';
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
  if (!vendorText) throw new Error('无法解析 CPU 厂商标识。');
  const volume = normalizeVolume(volumeSerial);
  if (!volume) throw new Error('无法读取系统卷序列号。');
  const preimage = `${boardSerial}|${vendorText}|${volume}`;
  return {
    machineId: crypto.createHash('sha256').update(preimage, 'utf8').digest('hex'),
    preimage,
    components: { boardSerial, cpuVendorText: vendorText, volumeSerial: volume },
  };
}

function readLocalHardware() {
  if (process.platform !== 'win32') {
    return Promise.reject(new Error('本机指纹读取目前支持 Windows。'));
  }
  const script = [
    "$ErrorActionPreference = 'SilentlyContinue'",
    "$board = (Get-CimInstance Win32_BaseBoard | Select-Object -First 1).SerialNumber",
    "$disk = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\" | Select-Object -First 1",
    "$vendor = (Get-ItemProperty 'HKLM:\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0').VendorIdentifier",
    "[pscustomobject]@{board=[string]$board; vendor=[string]$vendor; volume=[string]$disk.VolumeSerialNumber} | ConvertTo-Json -Compress",
  ].join('\n');
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  return new Promise((resolve, reject) => {
    execFile(
      'powershell.exe',
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
      { windowsHide: true, timeout: 12000, maxBuffer: 64 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error('无法访问本机硬件标识，请稍后重试。'));
          return;
        }
        try {
          const raw = JSON.parse(String(stdout || '').trim());
          const boardSerial = String(raw.board || '').trim();
          const result = computeMachineId({ boardSerial, cpuVendor: raw.vendor, volumeSerial: raw.volume });
          resolve(result);
        } catch {
          reject(new Error('读取到的本机硬件标识不完整，无法计算指纹。'));
        }
      },
    );
  });
}

module.exports = { cpuVendorText, normalizeVolume, computeMachineId, readLocalHardware };
