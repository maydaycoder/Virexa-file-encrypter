/* crypto-worker.js — Off-thread Web Worker wrapper for crypto-engine.js
 * Uses Transferable ArrayBuffers for zero-copy messaging and supports cancel via worker.terminate().
 */
'use strict';

importScripts('./format.js', './crypto-engine.js');

self.onmessage = async function (event) {
  const msg = event.data || {};
  const id = msg.id;
  const mode = msg.mode;
  const buffer = msg.buffer;
  const password = msg.password;

  try {
    if (mode === 'encrypt') {
      const result = await self.EncCrypto.encryptBuffer(buffer, password);
      self.postMessage(
        { id: id, ok: true, buffer: result.buffer, formatLabel: result.formatLabel },
        [result.buffer]
      );
    } else if (mode === 'decrypt') {
      const result = await self.EncCrypto.decryptBuffer(buffer, password);
      self.postMessage(
        { id: id, ok: true, buffer: result.buffer, formatLabel: result.formatLabel },
        [result.buffer]
      );
    } else {
      throw new Error('Unknown crypto mode: ' + String(mode));
    }
  } catch (err) {
    self.postMessage({
      id: id,
      ok: false,
      error: {
        name: err && err.name ? err.name : 'Error',
        code: err && err.code ? err.code : null,
        message: err && err.message ? err.message : 'Unknown error'
      }
    });
  }
};
