# Offline Local File Encryptor Framework

A modular, zero-knowledge, 100% client-side file encryption framework designed to run both as a static website (HTTPS / PWA) and across Android, iOS, macOS, and Windows browsers.

## Architecture

```
encryption-framework/
├── index.html              # CSP-clean semantic markup (zero inline JS/CSS)
├── styles.css              # Cross-platform responsive UI (safe areas, 16px floor, dark mode)
├── manifest.webmanifest    # PWA manifest for offline installability
├── sw.js                   # Offline-first Service Worker (caches local assets only)
├── _headers                # Security headers for Cloudflare Pages / Netlify
├── nginx.conf              # Drop-in Nginx server block with strict CSP
└── src/
    ├── format.js           # ENC2 authenticated header builder/parser + legacy v1 support
    ├── sanitize.js         # Filename sanitizer, BiDi/reserved-name guard, passphrase meter
    ├── crypto-engine.js    # Pure zero-DOM Web Crypto core (PBKDF2-SHA256 + AES-256-GCM)
    ├── crypto-worker.js    # Off-thread Web Worker (Transferable ArrayBuffers, cancelable)
    └── app.js              # UI controller with Web Worker dispatch & main-thread fallback
```

## Binary Format

### v2 Authenticated Envelope (`ENC2`)
```
[4B magic "ENC2"][1B version=2][4B big-endian PBKDF2 iterations][16B salt][12B IV][ciphertext + 16B GCM tag]
```
- The first **37 bytes** (`magic` through `IV`) are passed as AES-256-GCM `additionalData` (AAD) to prevent header or iteration-count tampering.
- Default key derivation: `PBKDF2-HMAC-SHA256`, `600,000` iterations, 256-bit key.
- Decryption enforces safe iteration bounds (`100,000`–`5,000,000`).

### Legacy v1 Compatibility
Files created without the `ENC2` header (`[16B salt][12B IV][ciphertext + 16B tag]`) are automatically detected and decrypted using `600,000` iterations.

## Local Development

```bash
# From inside encryption-framework/
python3 -m http.server 8000
# Open http://localhost:8000
```

## Security Notes

- **Zero external dependencies:** No CDNs, analytics, or third-party scripts.
- **Strict CSP:** Externalized JS/CSS lets you run with `script-src 'self'; style-src 'self'; frame-ancestors 'none'`.
  - Note: `connect-src 'self'` is included in `_headers` and `nginx.conf` solely so `sw.js` can cache local assets offline. If you remove `sw.js`, you can tighten it to `connect-src 'none'`.
- **Cross-OS compatibility:** Unicode `NFC` normalization on encrypt with automatic raw-encoding fallback on decrypt ensures accented passphrases work across macOS, Windows, iOS, and Android.
- **Filename safety:** Strips BiDi override/isolate controls, control characters, `DEL`, leading dots/spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`). Decrypted files are always downloaded as `application/octet-stream`.
