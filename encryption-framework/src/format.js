/* format.js — Authenticated ENC2 binary envelope + legacy v1 parser
 * Works in browser main thread, Web Workers, and Node.js.
 */
(function (globalScope) {
  'use strict';

  const MAGIC = new Uint8Array([0x45, 0x4E, 0x43, 0x32]); // "ENC2"
  const FORMAT_VERSION = 2;
  const DEFAULT_ITERATIONS = 600000;
  const MIN_SAFE_ITERATIONS = 100000;
  const MAX_SAFE_ITERATIONS = 5000000;
  const SALT_LEN = 16;
  const IV_LEN = 12;
  const GCM_TAG_LEN = 16;
  const V2_PREFIX_LEN = 4 + 1 + 4; // magic (4) + version (1) + iterations (4)
  const V2_HEADER_LEN = V2_PREFIX_LEN + SALT_LEN + IV_LEN; // 37 bytes

  function hasV2Magic(data) {
    if (!data || data.byteLength < V2_HEADER_LEN + GCM_TAG_LEN) return false;
    for (let i = 0; i < MAGIC.length; i++) {
      if (data[i] !== MAGIC[i]) return false;
    }
    return true;
  }

  function buildV2Header(salt, iv, iterations) {
    const iter = Number.isInteger(iterations) ? iterations : DEFAULT_ITERATIONS;
    if (iter < MIN_SAFE_ITERATIONS || iter > MAX_SAFE_ITERATIONS) {
      throw new RangeError('PBKDF2 iterations out of safe bounds.');
    }
    if (!salt || salt.byteLength !== SALT_LEN) {
      throw new TypeError('Salt must be ' + SALT_LEN + ' bytes.');
    }
    if (!iv || iv.byteLength !== IV_LEN) {
      throw new TypeError('IV must be ' + IV_LEN + ' bytes.');
    }

    const header = new Uint8Array(V2_HEADER_LEN);
    header.set(MAGIC, 0);
    header[4] = FORMAT_VERSION;
    const view = new DataView(header.buffer);
    view.setUint32(5, iter, false); // big-endian
    header.set(salt, V2_PREFIX_LEN);
    header.set(iv, V2_PREFIX_LEN + SALT_LEN);
    return header;
  }

  function packV2(header, ciphertextBuffer) {
    const ct = new Uint8Array(ciphertextBuffer);
    const out = new Uint8Array(header.byteLength + ct.byteLength);
    out.set(header, 0);
    out.set(ct, header.byteLength);
    return out;
  }

  function parseEnvelope(fileBuffer) {
    const data = fileBuffer instanceof Uint8Array ? fileBuffer : new Uint8Array(fileBuffer);

    if (hasV2Magic(data)) {
      const version = data[4];
      if (version !== FORMAT_VERSION) {
        const err = new Error('Unsupported encrypted file version (' + version + ').');
        err.code = 'UNSUPPORTED_VERSION';
        throw err;
      }
      const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
      const iterations = view.getUint32(5, false);
      if (iterations < MIN_SAFE_ITERATIONS || iterations > MAX_SAFE_ITERATIONS) {
        const err = new Error('Invalid or unsafe PBKDF2 iteration count in file header.');
        err.code = 'INVALID_HEADER';
        throw err;
      }
      return {
        format: 'v2',
        label: 'v2 AAD',
        version: version,
        iterations: iterations,
        aad: data.slice(0, V2_HEADER_LEN),
        salt: data.slice(V2_PREFIX_LEN, V2_PREFIX_LEN + SALT_LEN),
        iv: data.slice(V2_PREFIX_LEN + SALT_LEN, V2_HEADER_LEN),
        ciphertext: data.slice(V2_HEADER_LEN)
      };
    }

    if (data.byteLength < SALT_LEN + IV_LEN + GCM_TAG_LEN) {
      const err = new Error('File is too small to be a valid encrypted payload.');
      err.code = 'FILE_TOO_SMALL';
      throw err;
    }

    return {
      format: 'v1',
      label: 'legacy v1',
      version: 1,
      iterations: DEFAULT_ITERATIONS,
      aad: null,
      salt: data.slice(0, SALT_LEN),
      iv: data.slice(SALT_LEN, SALT_LEN + IV_LEN),
      ciphertext: data.slice(SALT_LEN + IV_LEN)
    };
  }

  const api = Object.freeze({
    MAGIC: MAGIC,
    FORMAT_VERSION: FORMAT_VERSION,
    DEFAULT_ITERATIONS: DEFAULT_ITERATIONS,
    MIN_SAFE_ITERATIONS: MIN_SAFE_ITERATIONS,
    MAX_SAFE_ITERATIONS: MAX_SAFE_ITERATIONS,
    SALT_LEN: SALT_LEN,
    IV_LEN: IV_LEN,
    GCM_TAG_LEN: GCM_TAG_LEN,
    V2_PREFIX_LEN: V2_PREFIX_LEN,
    V2_HEADER_LEN: V2_HEADER_LEN,
    hasV2Magic: hasV2Magic,
    buildV2Header: buildV2Header,
    packV2: packV2,
    parseEnvelope: parseEnvelope
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    globalScope.EncFormat = api;
  }
})(typeof self !== 'undefined' ? self : this);
