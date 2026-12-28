/* crypto-engine.js — Pure zero-DOM Web Crypto core
 * Depends on EncFormat (format.js). Runs in main thread, Web Worker, or Node.js.
 */
(function (globalScope) {
  'use strict';

  const Format = (typeof module !== 'undefined' && module.exports)
    ? require('./format.js')
    : globalScope.EncFormat;

  function getCrypto(customCrypto) {
    const c = customCrypto || globalScope.crypto;
    if (!c || typeof c.getRandomValues !== 'function' || !c.subtle) {
      return null;
    }
    return c;
  }

  function isCryptoSupported(customCrypto) {
    const c = getCrypto(customCrypto);
    return Boolean(
      c &&
      typeof c.subtle.importKey === 'function' &&
      typeof c.subtle.deriveKey === 'function' &&
      typeof c.subtle.encrypt === 'function' &&
      typeof c.subtle.decrypt === 'function' &&
      typeof TextEncoder === 'function'
    );
  }

  function zeroizeBytes(buf) {
    if (buf && typeof buf.fill === 'function') {
      buf.fill(0);
    }
  }

  async function deriveKey(passwordStr, salt, iterations, usage, customCrypto) {
    const c = getCrypto(customCrypto);
    if (!c) throw new Error('Web Crypto API is unavailable.');

    const enc = new TextEncoder();
    const pwBytes = enc.encode(passwordStr);
    try {
      const keyMaterial = await c.subtle.importKey(
        'raw',
        pwBytes,
        'PBKDF2',
        false,
        ['deriveKey']
      );
      return await c.subtle.deriveKey(
        { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        [usage]
      );
    } finally {
      zeroizeBytes(pwBytes);
    }
  }

  async function encryptBuffer(fileBuffer, passwordStr, options) {
    const opts = options || {};
    const c = getCrypto(opts.crypto);
    if (!c) throw new Error('Web Crypto API is unavailable.');

    const iterations = Number.isInteger(opts.iterations)
      ? opts.iterations
      : Format.DEFAULT_ITERATIONS;

    const normalized = typeof passwordStr.normalize === 'function'
      ? passwordStr.normalize('NFC')
      : passwordStr;

    const salt = c.getRandomValues(new Uint8Array(Format.SALT_LEN));
    const iv = c.getRandomValues(new Uint8Array(Format.IV_LEN));
    const header = Format.buildV2Header(salt, iv, iterations);
    const key = await deriveKey(normalized, salt, iterations, 'encrypt', c);

    const encrypted = await c.subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: header },
      key,
      fileBuffer
    );

    const packed = Format.packV2(header, encrypted);
    return {
      buffer: packed.buffer,
      formatLabel: 'v2 AAD',
      iterations: iterations
    };
  }

  async function decryptBuffer(fileBuffer, rawPassword, options) {
    const opts = options || {};
    const c = getCrypto(opts.crypto);
    if (!c) throw new Error('Web Crypto API is unavailable.');

    const env = Format.parseEnvelope(fileBuffer);
    const normalized = typeof rawPassword.normalize === 'function'
      ? rawPassword.normalize('NFC')
      : rawPassword;

    async function attempt(candidate) {
      const key = await deriveKey(candidate, env.salt, env.iterations, 'decrypt', c);
      const params = env.aad
        ? { name: 'AES-GCM', iv: env.iv, additionalData: env.aad }
        : { name: 'AES-GCM', iv: env.iv };
      return await c.subtle.decrypt(params, key, env.ciphertext);
    }

    let decrypted;
    try {
      decrypted = await attempt(normalized);
    } catch (firstErr) {
      if (rawPassword !== normalized) {
        decrypted = await attempt(rawPassword);
      } else {
        throw firstErr;
      }
    }

    return {
      buffer: decrypted,
      formatLabel: env.label,
      iterations: env.iterations
    };
  }

  const api = Object.freeze({
    isCryptoSupported: isCryptoSupported,
    zeroizeBytes: zeroizeBytes,
    deriveKey: deriveKey,
    encryptBuffer: encryptBuffer,
    decryptBuffer: decryptBuffer
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    globalScope.EncCrypto = api;
  }
})(typeof self !== 'undefined' ? self : this);
