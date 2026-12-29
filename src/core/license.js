'use strict';

/**
 * License payload construction, RSA signing and verification.
 * The canonical format follows the offline model under ../analysis:
 *   normal : license_id|machine_id|issued|expires|type
 *   dual   : license_id|machine_id|machine_id_2|issued|expires|type|true
 * Signing / verification use RSA PKCS#1 v1.5 with SHA-256.
 */

const crypto = require('node:crypto');

const TEXT_LIMITS = {
  id: /^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$/,
  type: /^[A-Z][A-Z0-9_-]{0,23}$/,
  machine: /^[a-fA-F0-9]{64}$/,
  date: /^\d{4}-\d{2}-\d{2}$/,
};

class LicenseError extends Error {
  constructor(message, code = 'INVALID_INPUT', field = null) {
    super(message);
    this.name = 'LicenseError';
    this.code = code;
    this.field = field;
  }
}

function validCalendarDate(value) {
  if (typeof value !== 'string' || !TEXT_LIMITS.date.test(value)) return false;
  const [year, month, day] = value.split('-').map(Number);
  if (year < 1970 || year > 2099 || month < 1 || month > 12 || day < 1) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  );
}

function utcToday(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

function addDaysUTC(dateString, days) {
  if (!validCalendarDate(dateString) || !Number.isInteger(days)) {
    throw new LicenseError('无法计算日期。', 'INVALID_DATE');
  }
  const [year, month, day] = dateString.split('-').map(Number);
  const date = new Date(Date.UTC(year, month - 1, day + days));
  return date.toISOString().slice(0, 10);
}

function daysBetweenUTC(fromString, toString) {
  const [fy, fm, fd] = fromString.split('-').map(Number);
  const [ty, tm, td] = toString.split('-').map(Number);
  return Math.round(
    (Date.UTC(ty, tm - 1, td) - Date.UTC(fy, fm - 1, fd)) / 86400000,
  );
}

function normalizeInput(input) {
  if (!input || typeof input !== 'object') {
    throw new LicenseError('缺少授权信息。', 'INVALID_INPUT');
  }

  const licenseId = String(input.licenseId ?? '').trim();
  if (!TEXT_LIMITS.id.test(licenseId)) {
    throw new LicenseError(
      '授权编号需为 1–31 位字母、数字或 . _ -，且以字母或数字开头。',
      'INVALID_ID',
      'licenseId',
    );
  }

  const type = String(input.type ?? '').trim().toUpperCase();
  if (!TEXT_LIMITS.type.test(type)) {
    throw new LicenseError('授权类型格式无效。', 'INVALID_TYPE', 'type');
  }

  const issued = String(input.issued ?? '').trim();
  const expires = String(input.expires ?? '').trim();
  if (!validCalendarDate(issued)) {
    throw new LicenseError('签发日期不是有效的日历日期。', 'INVALID_DATE', 'issued');
  }
  if (!validCalendarDate(expires)) {
    throw new LicenseError('到期日期不是有效的日历日期。', 'INVALID_DATE', 'expires');
  }
  if (expires < issued) {
    throw new LicenseError('到期日期不能早于签发日期。', 'DATE_ORDER', 'expires');
  }

  const rawIds = Array.isArray(input.machineIds) ? input.machineIds : [];
  if (rawIds.length < 1 || rawIds.length > 2) {
    throw new LicenseError('请提供一台或两台设备的机器码。', 'INVALID_MACHINE', 'machineIds');
  }
  const machineIds = [];
  for (const value of rawIds) {
    const candidate = String(value ?? '').replace(/\s+/g, '');
    if (!TEXT_LIMITS.machine.test(candidate)) {
      throw new LicenseError('机器码应为 64 位十六进制指纹。', 'INVALID_MACHINE', 'machineIds');
    }
    machineIds.push(candidate.toLowerCase());
  }
  if (machineIds.length === 2 && machineIds[0] === machineIds[1]) {
    throw new LicenseError('双机授权的两个机器码不能相同。', 'DUPLICATE_MACHINE', 'machineIds');
  }

  return { licenseId, machineIds, issued, expires, type };
}

function canonicalMessage(fields) {
  if (fields.dual === true) {
    return [
      fields.license_id,
      fields.machine_id,
      fields.machine_id_2,
      fields.issued,
      fields.expires,
      fields.type,
      'true',
    ].join('|');
  }
  return [
    fields.license_id,
    fields.machine_id,
    fields.issued,
    fields.expires,
    fields.type,
  ].join('|');
}

function toDocument(normalized) {
  const dual = normalized.machineIds.length === 2;
  const doc = {
    license_id: normalized.licenseId,
    machine_id: normalized.machineIds[0],
  };
  if (dual) {
    doc.machine_id_2 = normalized.machineIds[1];
    doc.dual = true;
  }
  doc.issued = normalized.issued;
  doc.expires = normalized.expires;
  doc.type = normalized.type;
  return doc;
}

function signLicense(input, privateKeyPem, options = {}) {
  if (typeof privateKeyPem !== 'string' || !privateKeyPem.trim()) {
    throw new LicenseError('当前没有可用于签发的私钥。', 'KEY_MISSING');
  }
  const normalized = normalizeInput(input);
  const doc = toDocument(normalized);
  const canonical = canonicalMessage(doc);
  let signature;
  try {
    const key = options.passphrase
      ? crypto.createPrivateKey({ key: privateKeyPem, passphrase: options.passphrase })
      : crypto.createPrivateKey(privateKeyPem);
    if (key.asymmetricKeyType !== 'rsa') {
      throw new Error('not an RSA key');
    }
    signature = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), {
      key,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    });
  } catch {
    throw new LicenseError('私钥无法完成 RSA 签名，请检查密钥格式。', 'KEY_INVALID');
  }
  doc.signature = signature.toString('base64');
  const license = { ...doc };
  const text = JSON.stringify(license, null, 2) + '\n';
  return { license, text, canonical, normalized, signatureBase64: doc.signature };
}

function isString(value) {
  return typeof value === 'string';
}

/**
 * Verification returns a result rather than throwing for ordinary invalid licenses.
 * code values follow the analysed verifier: 0 valid, 1 malformed, 2 expired,
 * 3 machine mismatch, 4 signature failure.
 */
function verifyLicense(text, options = {}) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return {
      code: 1,
      valid: false,
      reason: '许可证不是有效的 JSON 文档。',
      checks: { format: false, signature: false, machine: 'skipped', period: 'skipped' },
    };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return {
      code: 1,
      valid: false,
      reason: '许可证结构无效。',
      checks: { format: false, signature: false, machine: 'skipped', period: 'skipped' },
    };
  }
  for (const field of ['license_id', 'machine_id', 'expires', 'signature']) {
    if (!isString(doc[field])) {
      return {
        code: 1,
        valid: false,
        reason: `缺少必需字段 ${field}。`,
        checks: { format: false, signature: false, machine: 'skipped', period: 'skipped' },
      };
    }
  }
  const dual = doc.dual === true;
  if (!isString(doc.issued)) doc.issued = '';
  if (!isString(doc.type)) doc.type = '';

  if (dual) {
    if (!isString(doc.machine_id_2) || !doc.machine_id_2) {
      return {
        code: 4,
        valid: false,
        reason: '双机许可证缺少有效的第二机器码。',
        checks: { format: true, signature: false, machine: 'skipped', period: 'skipped' },
      };
    }
  }

  const canonical = canonicalMessage(doc);
  let signatureOk = false;
  try {
    const publicKey = crypto.createPublicKey(options.publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'rsa') throw new Error('not RSA');
    const signature = Buffer.from(doc.signature, 'base64');
    if (!signature.length) throw new Error('empty signature');
    signatureOk = crypto.verify('sha256', Buffer.from(canonical, 'utf8'), {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    }, signature);
  } catch {
    signatureOk = false;
  }

  const checks = {
    format: true,
    signature: signatureOk,
    machine: 'skipped',
    period: 'skipped',
  };
  if (!signatureOk) {
    return { code: 4, valid: false, reason: '签名与当前选择的公钥不匹配。', checks };
  }

  let normalizedMachine = null;
  if (isString(options.machineId) && options.machineId.replace(/\s+/g, '')) {
    normalizedMachine = options.machineId.replace(/\s+/g, '').toLowerCase();
    if (!TEXT_LIMITS.machine.test(normalizedMachine)) {
      return {
        code: 3,
        valid: false,
        reason: '待验证的机器码不是有效的 64 位十六进制指纹。',
        checks: { ...checks, machine: 'fail' },
      };
    }
    const allowed = dual ? [doc.machine_id, doc.machine_id_2] : [doc.machine_id];
    if (!allowed.includes(normalizedMachine)) {
      return {
        code: 3,
        valid: false,
        reason: '签名有效，但许可证未绑定到这台设备。',
        checks: { ...checks, machine: 'fail' },
      };
    }
    checks.machine = 'pass';
  }

  // The expiry string is interpreted as the end of that UTC calendar day.
  const expiry = Date.parse(`${doc.expires}T23:59:59Z`);
  const now = options.now instanceof Date ? options.now : new Date(options.now ?? Date.now());
  if (!Number.isFinite(expiry) || !Number.isFinite(now.getTime())) {
    return {
      code: 1,
      valid: false,
      reason: '到期日期无法解析。',
      checks: { ...checks, period: 'fail' },
    };
  }
  if (now.getTime() > expiry) {
    return {
      code: 2,
      valid: false,
      reason: '签名有效，但许可证已超过到期时间（当日 23:59:59 UTC）。',
      checks: { ...checks, period: 'fail' },
      document: doc,
    };
  }
  checks.period = 'pass';
  return {
    code: 0,
    valid: true,
    reason: '签名、有效期' + (checks.machine === 'pass' ? '与机器绑定' : '') + '全部通过。',
    checks,
    document: doc,
    canonical,
  };
}

function licenseStatus(document, now = new Date()) {
  const expiry = Date.parse(`${document.expires}T23:59:59Z`);
  return Number.isFinite(expiry) && now.getTime() <= expiry ? 'valid' : 'expired';
}

module.exports = {
  LicenseError,
  TEXT_LIMITS,
  normalizeInput,
  canonicalMessage,
  signLicense,
  verifyLicense,
  validCalendarDate,
  utcToday,
  addDaysUTC,
  daysBetweenUTC,
  licenseStatus,
};
