'use strict';

/**
 * Public verification key recovered from the analysed desktop application.
 * Keeping a public key in the app reveals nothing secret: it can only verify
 * existing signatures. A matching private key is needed to sign for it.
 */
const targetPublicKeyPem = [
  '-----BEGIN PUBLIC KEY-----',
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwg+vGRx8w/T3gf+MpWQn',
  'Azj12xkPoEjNJFwoREI8x2E3ELDa2tgZYn6k0mDRdsZ1PX70GNpzzCItjWuY5jre',
  'fhZ75SRS1urdpffVIdCUSqmcRysihXR2aOvFn7OGiTelFeBwRLiBfQMoocrFBj4k',
  'x6vT3fJv75Vry2t4qTgA32pBIrwhi2W7IJwydLxHQdtV1jqnQiNOGiR/+P/LsKRB',
  'wQMrdzUtRFMEfsqgHJ0AArFGi+lFBSW71QFar3lS4s+dQzAtXIH/jLmC+y0Vtihi',
  'EW8RaQNOOFdRZkt17wKZxy+MNGCg+U1mcp6jyn+EI5PwcuyR5FGwX6gGI4AGFFoO',
  'UwIDAQAB',
  '-----END PUBLIC KEY-----',
  '',
].join('\n');

const targetFingerprint = '5c234d0314ccc654e665e10bce3b62ed3b30798ed9013eecb8b5827a41e5db67';

module.exports = { targetPublicKeyPem, targetFingerprint };
