'use strict';

const crypto = require('node:crypto');

function publicKeyDetails(publicKeyPem) {
  const key = crypto.createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== 'rsa') {
    throw new Error('Only RSA keys are supported.');
  }
  const spki = key.export({ type: 'spki', format: 'der' });
  const jwk = key.export({ format: 'jwk' });
  const modulus = Buffer.from(jwk.n, 'base64url');
  return {
    spkiDer: spki,
    modulusDer: modulus,
    bits: key.asymmetricKeyDetails?.modulusLength ?? modulus.length * 8,
    exponent: Number(jwk.e ? Buffer.from(jwk.e, 'base64url').readUIntBE(0, Buffer.from(jwk.e, 'base64url').length) : 65537),
    fingerprint: crypto.createHash('sha256').update(spki).digest('hex'),
    modulusSha256: crypto.createHash('sha256').update(modulus).digest('hex'),
  };
}

function samePublicKey(firstPem, secondPem) {
  try {
    const a = publicKeyDetails(firstPem);
    const b = publicKeyDetails(secondPem);
    return a.spkiDer.length === b.spkiDer.length &&
      crypto.timingSafeEqual(a.spkiDer, b.spkiDer);
  } catch {
    return false;
  }
}

function createKeyPair() {
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicExponent: 65537,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: pair.publicKey, privateKeyPem: pair.privateKey };
}

function createKeyPairAsync(modulusLength = 2048) {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair('rsa', {
      modulusLength,
      publicExponent: 65537,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    }, (error, publicKey, privateKey) => {
      if (error) {
        reject(error);
        return;
      }
      resolve({ publicKeyPem: publicKey, privateKeyPem: privateKey });
    });
  });
}

function inspectPrivateKey(privateKeyPem) {
  if (typeof privateKeyPem !== 'string' || privateKeyPem.length > 32768) {
    throw new Error('私钥文件过大或为空。');
  }
  const key = crypto.createPrivateKey(privateKeyPem.trim() + '\n');
  if (key.asymmetricKeyType !== 'rsa') {
    throw new Error('仅支持 RSA 私钥。');
  }
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (bits < 2048) {
    throw new Error('RSA 密钥长度至少需要 2048 位。');
  }
  if (bits > 8192) {
    throw new Error('RSA 密钥长度超出支持范围。');
  }
  const publicKeyPem = crypto.createPublicKey(key).export({ type: 'spki', format: 'pem' });
  const normalizedPrivateKeyPem = key.export({ type: 'pkcs8', format: 'pem' });
  return {
    publicKeyPem,
    privateKeyPem: normalizedPrivateKeyPem,
    bits,
    publicInfo: publicKeyDetails(publicKeyPem),
  };
}

module.exports = { publicKeyDetails, samePublicKey, createKeyPair, createKeyPairAsync, inspectPrivateKey };
