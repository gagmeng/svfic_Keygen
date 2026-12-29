'use strict';

/**
 * Pure helpers for launching an unmodified Svfic v1.52 with a temporary
 * in-process verification key. No Electron or native-module dependency lives
 * here, so the validation rules can be unit tested with node:test.
 */
const crypto = require('node:crypto');
const path = require('node:path');
const { LicenseError, verifyLicense } = require('./license');
const { publicKeyDetails } = require('./keys');
const { targetPublicKeyPem } = require('./official-key');

const RUNTIME_KEY_BYTES = 451;
const RUNTIME_KEY_RVA = 0x1B9620;
const RUNTIME_TARGET_VERSION = '1.52';
const HELPER_FILENAME = 'svfic_memory_runtime.exe';

function runtimePublicKey(privateKeyPem, embeddedPem = targetPublicKeyPem) {
  let privateKey;
  let publicKey;
  try {
    privateKey = crypto.createPrivateKey(privateKeyPem);
    publicKey = crypto.createPublicKey(privateKey);
  } catch {
    throw new LicenseError('无法读取签发私钥，不能准备运行时公钥。', 'RUNTIME_KEY_INVALID');
  }
  if (privateKey.asymmetricKeyType !== 'rsa') {
    throw new LicenseError('运行时启动仅支持 RSA 签发密钥。', 'RUNTIME_KEY_INVALID');
  }
  if (privateKey.asymmetricKeyDetails?.modulusLength !== 2048) {
    throw new LicenseError(
      '运行时公钥槽位仅支持 RSA-2048。请选择或创建 2048 位签发密钥，再用它签发。',
      'RUNTIME_KEY_SIZE',
    );
  }
  const pem = publicKey.export({ type: 'spki', format: 'pem' });
  if (Buffer.byteLength(pem, 'utf8') !== RUNTIME_KEY_BYTES) {
    throw new LicenseError('这张公钥的 SPKI PEM 长度与运行时槽位不符。', 'RUNTIME_KEY_SIZE');
  }
  const details = publicKeyDetails(pem);
  const embedded = publicKeyDetails(embeddedPem);
  if (details.spkiDer.length === embedded.spkiDer.length &&
      crypto.timingSafeEqual(details.spkiDer, embedded.spkiDer)) {
    throw new LicenseError(
      '这张公钥与原程序内置的验证公钥相同，不能用于运行时加载。请改用自建密钥。',
      'RUNTIME_KEY_EMBEDDED',
    );
  }
  return { pem, fingerprint: details.fingerprint, bits: details.bits };
}

/**
 * Recheck the history record's signed document with the public half of the
 * private key that will be loaded. This rejects stale or altered records
 * before the helper starts a process.
 */
function validateRuntimeLicense(record, publicKeyPem, now = new Date()) {
  if (!record || typeof record.text !== 'string') {
    throw new LicenseError('找不到已签发的许可证记录。', 'RUNTIME_LICENSE_MISSING');
  }
  const result = verifyLicense(record.text, { publicKeyPem, now });
  if (!result.valid) {
    if (result.code === 2) {
      throw new LicenseError('这张许可证已过期，请重新签发后再启动。', 'RUNTIME_LICENSE_EXPIRED');
    }
    throw new LicenseError('许可证的签名或内容与所选签发密钥不匹配。请重新签发。', 'RUNTIME_LICENSE_INVALID');
  }
  return result;
}

/**
 * First choice is an explicit SVFIC_TARGET_PATH. Otherwise look for the
 * untouched sample in its development-workspace location, both when svfic
 * runs from source and from certa/dist/win-unpacked/resources.
 */
function resolveDefaultTarget({ isPackaged, appPath, resourcesPath, env = process.env, exists }) {
  const candidates = [];
  if (env.SVFIC_TARGET_PATH) return path.resolve(env.SVFIC_TARGET_PATH);
  if (isPackaged && resourcesPath) {
    candidates.push(path.resolve(resourcesPath, '..', '..', '..', '..', 'svficV1.52', 'Svfic.exe'));
  } else if (appPath) {
    candidates.push(path.resolve(appPath, '..', 'svficV1.52', 'Svfic.exe'));
  }
  return candidates.find(candidate => exists(candidate)) || candidates[0] || '';
}

function helperEnvironment(environment, sessionDirectory) {
  return {
    ...environment,
    APPDATA: path.join(sessionDirectory, 'appdata'),
    CERTA_RUNTIME_SESSION: sessionDirectory,
  };
}

function parseHelperLine(text) {
  if (typeof text !== 'string') return null;
  const line = text.split(/\r?\n/).find(item => item.trim().startsWith('{'));
  if (!line) return null;
  try {
    const value = JSON.parse(line.trim());
    return value && typeof value.ok === 'boolean' ? value : null;
  } catch {
    return null;
  }
}

const HELPER_MESSAGES = {
  TARGET_HASH: '所选文件不是受支持的原始 Svfic v1.52 主程序（SHA-256 不匹配）。请选择原始 Svfic.exe。',
  DLL_HASH: '所选目录中的 svfrt.dll 不是受支持的原始版本（SHA-256 不匹配）。请选择未修改的 Svfic v1.52 目录。',
  TARGET_READ: '无法读取所选 Svfic.exe，请检查路径和读取权限。',
  DLL_READ: '无法读取所选目录中的 svfrt.dll，请确认文件完整。',
  DLL_KEY_READ: '无法读取原始 svfrt.dll 的公钥区段，请确认文件未损坏。',
  DLL_KEY_FORMAT: '原始 svfrt.dll 的公钥区段格式与受支持版本不符。',
  ORIGINAL_KEY_MISMATCH: '目标进程中的原始公钥与磁盘基线不一致，已停止启动。',
  DUPLICATE_DLL_LOAD: '目标进程出现了重复的模块加载，已停止启动。',
  KEY_UNCHANGED: '签名密钥对应的公钥与原程序内置公钥相同，不能形成内存替换。请使用另一个 RSA-2048 自建密钥重新签发。',
  KEY_FORMAT: '准备给运行时的公钥格式无效。',
  INPUT_SIZE: '运行时的公钥不是预期的 451 字节，请使用 RSA-2048 自建密钥。',
  WAIT_TIMEOUT: '等待目标加载 svfrt.dll 超时，已取消本次启动。',
  TARGET_EXITED: '目标程序在加载验证模块前已退出。',
  TARGET_EXITED_AFTER_PATCH: '目标程序在写入公钥后立即退出。',
  TARGET_PATH: 'Svfic.exe 的路径无效。',
  MEMORY_PROTECT: '无法在目标进程中设置公钥页的写入权限。',
  MEMORY_WRITE: '无法把公钥写入目标进程的内存。',
  MEMORY_RESTORE_PROTECT: '已写入内存，但无法恢复公钥页的原始内存保护。',
  MEMORY_READ: '无法从目标进程读取原始公钥。',
  MEMORY_VERIFY: '写入后的内存公钥校验失败。',
  DETACH: '已写入内存，但无法让目标进程脱离临时调试器。',
};

const WIN32_MESSAGES = {
  TARGET_START: '无法启动 Svfic.exe',
  DEBUG_WAIT: '等待目标进程加载事件失败',
  DEBUG_CONTINUE: '继续目标进程执行失败',
  PROCESS_QUERY: '无法查询目标进程状态',
  MEMORY_PROTECT: '无法在目标进程中设置内存保护',
  MEMORY_WRITE: '无法写入目标进程内存',
  MEMORY_RESTORE_PROTECT: '无法恢复目标进程的内存保护',
};

function runtimeErrorMessage(message) {
  const code = String(message?.error || 'INTERNAL');
  const detail = Number.isFinite(Number(message?.win32)) ? Number(message.win32) : 0;
  if (WIN32_MESSAGES[code] && detail) {
    return `${WIN32_MESSAGES[code]}（Windows 错误码 ${detail}）。`;
  }
  return HELPER_MESSAGES[code] || `运行时公钥加载失败（${code}${detail ? ` / ${detail}` : ''}）。`;
}

module.exports = {
  RUNTIME_KEY_BYTES,
  RUNTIME_KEY_RVA,
  RUNTIME_TARGET_VERSION,
  HELPER_FILENAME,
  runtimePublicKey,
  validateRuntimeLicense,
  resolveDefaultTarget,
  helperEnvironment,
  parseHelperLine,
  runtimeErrorMessage,
};
