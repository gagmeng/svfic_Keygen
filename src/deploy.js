'use strict';

/**
 * Shared deployment vocabulary. The supported Svfic installation is modified
 * in place by resident.js; no original DLL is patched and no program copy is
 * produced. Public-key validation is shared with the installer and the native
 * adapter contract lives in native/svfic_resident_proxy.c.
 */
const crypto = require('node:crypto');
const { publicKeyDetails } = require('./core/keys');
const { targetPublicKeyPem, targetFingerprint } = require('./core/official-key');

const SUPPORTED_VERSION = '1.52';
const ORIGINAL_EXE_SHA256 = '9846daa69521a5a4377419387158390817e01ed3c451a5beb1765103a3b85c5c';
const ORIGINAL_DLL_SHA256 = 'fcb7ddbb62a292bf8c42ce68d4d4e470ac7e1c2769510d142825046b93237380';
const PUBLIC_KEY_RVA = 0x1B9620;
const PUBLIC_KEY_LENGTH = 451;
const PUBLIC_KEY_MASK = 0xAB;
const PEM_PREFIX = '-----BEGIN PUBLIC KEY-----\n';
const PEM_SUFFIX = '-----END PUBLIC KEY-----\n';
// Adapter lifecycle, in the order emitted by resident.installInPlace.
const DEPLOY_STAGES = Object.freeze(['validating', 'staging', 'installing', 'verifying', 'complete']);

class DeployError extends Error {
  constructor(code, message, details, cause) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = 'DeployError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function isSupportedExecutableHash(value) {
  return typeof value === 'string' && value.toLowerCase() === ORIGINAL_EXE_SHA256;
}

function isSupportedDllHash(value) {
  return typeof value === 'string' && value.toLowerCase() === ORIGINAL_DLL_SHA256;
}

/** Validate the RSA-2048 SPKI PEM that the adapter reads from .certa/public.key. */
function validatePublicKey(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || !publicKeyPem || publicKeyPem.length > 8192 ||
      publicKeyPem.includes('\0') || /PRIVATE KEY/.test(publicKeyPem)) {
    throw new DeployError('PUBLIC_KEY_INVALID', '部署公钥无效：需要自建 RSA-2048 签发密钥对应的公钥 PEM（不能传入私钥）。');
  }
  let key;
  try { key = crypto.createPublicKey(publicKeyPem); }
  catch (error) { throw new DeployError('PUBLIC_KEY_INVALID', '无法解析部署公钥，请提供有效的 RSA 公钥 PEM。', undefined, error); }
  if (key.asymmetricKeyType !== 'rsa') throw new DeployError('PUBLIC_KEY_INVALID', '原目录部署仅支持 RSA 签发密钥对应的公钥。');
  if (key.asymmetricKeyDetails?.modulusLength !== 2048) throw new DeployError('PUBLIC_KEY_SIZE', '原目录部署仅支持 RSA-2048 签发密钥。');
  let canonical;
  try { canonical = key.export({ type: 'spki', format: 'pem' }); }
  catch (error) { throw new DeployError('PUBLIC_KEY_INVALID', '无法规范化部署公钥。', undefined, error); }
  if (canonical !== publicKeyPem) throw new DeployError('PUBLIC_KEY_FORMAT', '部署公钥需为规范的 SPKI PEM：使用 LF 换行、单一公钥块，末尾保留一个换行。');
  if (Buffer.byteLength(canonical, 'utf8') !== PUBLIC_KEY_LENGTH || !canonical.startsWith(PEM_PREFIX) || !canonical.endsWith(PEM_SUFFIX)) {
    throw new DeployError('PUBLIC_KEY_FORMAT', '部署公钥需为 451 字节的 RSA-2048 SPKI PEM。');
  }
  let details, embedded;
  try { details = publicKeyDetails(canonical); embedded = publicKeyDetails(targetPublicKeyPem); }
  catch (error) { throw new DeployError('PUBLIC_KEY_INVALID', '无法计算部署公钥指纹。', undefined, error); }
  if (details.fingerprint === targetFingerprint ||
      (details.spkiDer.length === embedded.spkiDer.length && crypto.timingSafeEqual(details.spkiDer, embedded.spkiDer))) {
    throw new DeployError('PUBLIC_KEY_EMBEDDED', '不能使用原程序内置的官方验证公钥，请选择自建 RSA-2048 签发密钥。');
  }
  return { pem: canonical, fingerprint: details.fingerprint, bits: details.bits, exponent: details.exponent };
}

module.exports = {
  SUPPORTED_VERSION, ORIGINAL_EXE_SHA256, ORIGINAL_DLL_SHA256,
  PUBLIC_KEY_RVA, PUBLIC_KEY_LENGTH, PUBLIC_KEY_MASK, DEPLOY_STAGES,
  DeployError, isSupportedExecutableHash, isSupportedDllHash, validatePublicKey,
};
