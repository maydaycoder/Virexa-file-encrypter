/* sanitize.js — Filename sanitization, passphrase scoring, and formatting helpers
 * Pure JS, zero DOM dependencies.
 */
(function (globalScope) {
  'use strict';

  const WIN_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;
  const BIDI_CTRL_RE = /[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
  const RISKY_EXT_RE = /\.(exe|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|scr|pif|com|hta|reg|dll|apk|ipa|dmg|pkg|app|command|sh|bash|zsh|py|rb|jar|html|htm|xhtml|svg)$/i;

  function sanitizeFilename(name) {
    let clean = String(name || '')
      .replace(BIDI_CTRL_RE, '')
      .replace(/[\\/:*?"<>|\u0000-\u001F\u007F]/g, '_')
      .replace(/^\.+/, '')
      .replace(/[.\s]+$/, '')
      .trim();

    if (!clean) clean = 'decrypted_file';
    if (WIN_RESERVED_RE.test(clean)) clean = '_' + clean;

    if (clean.length > 240) {
      const dotIdx = clean.lastIndexOf('.');
      if (dotIdx > 0 && clean.length - dotIdx <= 20) {
        const ext = clean.slice(dotIdx);
        clean = clean.slice(0, 240 - ext.length) + ext;
      } else {
        clean = clean.slice(0, 240);
      }
    }
    return clean;
  }

  function getEncryptFilename(originalName) {
    return sanitizeFilename(sanitizeFilename(originalName || 'file') + '.enc');
  }

  function getDecryptFilename(originalName) {
    const name = String(originalName || '');
    if (/\.enc$/i.test(name)) {
      return sanitizeFilename(name.slice(0, -4) || 'decrypted_file');
    }
    return sanitizeFilename('decrypted_' + (name || 'file'));
  }

  function isRiskyExtension(filename) {
    return RISKY_EXT_RE.test(String(filename || ''));
  }

  function normalizePassphrase(password) {
    const raw = String(password || '');
    return typeof raw.normalize === 'function' ? raw.normalize('NFC') : raw;
  }

  function evaluatePassphrase(pw) {
    if (!pw) return { score: 0, label: '', color: '#334155', pct: 0 };
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9\s]/.test(pw)) pool += 32;
    if (/\s/.test(pw)) pool += 10;
    const uniqueChars = new Set(pw).size;
    let entropy = pool > 0 ? pw.length * Math.log2(pool) : 0;

    if (uniqueChars <= Math.max(2, pw.length * 0.25)) entropy *= 0.45;
    if (/^(012345|123456|abcdef|qwerty|password|letmein)/i.test(pw)) entropy *= 0.4;

    if (entropy < 36 || pw.length < 8) {
      return { score: 1, label: 'Weak', color: '#f87171', pct: 25 };
    }
    if (entropy < 55 || pw.length < 10) {
      return { score: 2, label: 'Fair', color: '#fbbf24', pct: 50 };
    }
    if (entropy < 75) {
      return { score: 3, label: 'Good', color: '#60a5fa', pct: 75 };
    }
    return { score: 4, label: 'Strong', color: '#34d399', pct: 100 };
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
    if (bytes < 1024) return bytes + ' B';
    const units = ['KB', 'MB', 'GB'];
    let val = bytes / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return (val >= 100 ? val.toFixed(0) : val.toFixed(1)) + ' ' + units[idx];
  }

  const api = Object.freeze({
    sanitizeFilename: sanitizeFilename,
    getEncryptFilename: getEncryptFilename,
    getDecryptFilename: getDecryptFilename,
    isRiskyExtension: isRiskyExtension,
    normalizePassphrase: normalizePassphrase,
    evaluatePassphrase: evaluatePassphrase,
    formatBytes: formatBytes
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    globalScope.EncSanitize = api;
  }
})(typeof self !== 'undefined' ? self : this);
