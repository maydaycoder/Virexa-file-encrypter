/* app.js — UI controller for the modular Offline File Encryptor framework
 * Dispatches crypto to src/crypto-worker.js when supported, with safe main-thread fallback.
 */
(function () {
  'use strict';

  const Sanitize = window.EncSanitize;
  const CryptoEngine = window.EncCrypto;

  const LARGE_FILE_BYTES = 100 * 1024 * 1024;
  const MOBILE_LARGE_FILE_BYTES = 50 * 1024 * 1024;
  const REVOKE_DELAY_MS = 60000;

  const fileInput = document.getElementById('fileInput');
  const dropZone = document.getElementById('dropZone');
  const dropTitle = document.getElementById('dropTitle');
  const dropMeta = document.getElementById('dropMeta');
  const fileActions = document.getElementById('fileActions');
  const clearFileBtn = document.getElementById('clearFileBtn');
  const sizeHint = document.getElementById('sizeHint');
  const passwordInput = document.getElementById('passwordInput');
  const confirmPasswordInput = document.getElementById('confirmPasswordInput');
  const togglePwBtn = document.getElementById('togglePwBtn');
  const eyeOpen = document.getElementById('eyeOpen');
  const eyeClosed = document.getElementById('eyeClosed');
  const strengthRow = document.getElementById('strengthRow');
  const strengthFill = document.getElementById('strengthFill');
  const strengthLabel = document.getElementById('strengthLabel');
  const pwHint = document.getElementById('pwHint');
  const confirmHint = document.getElementById('confirmHint');
  const clearPwToggle = document.getElementById('clearPwToggle');
  const encBtn = document.getElementById('encBtn');
  const decBtn = document.getElementById('decBtn');
  const cancelBtn = document.getElementById('cancelBtn');
  const statusEl = document.getElementById('status');
  const compatBanner = document.getElementById('compatBanner');
  const resultPanel = document.getElementById('resultPanel');
  const resultInfo = document.getElementById('resultInfo');
  const dangerNote = document.getElementById('dangerNote');
  const downloadAgainBtn = document.getElementById('downloadAgainBtn');
  const shareBtn = document.getElementById('shareBtn');
  const wipeResultBtn = document.getElementById('wipeResultBtn');

  let selectedFile = null;
  let isBusy = false;
  let activeWorker = null;
  let activeJobId = 0;
  let lastResult = null;
  let revokeTimer = null;

  function isMobileDevice() {
    const ua = navigator.userAgent || '';
    return /Android|iPhone|iPad|iPod/i.test(ua) ||
      (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  }

  function setStatus(msg, type, showSpinner) {
    statusEl.textContent = '';
    statusEl.className = type || '';
    if (!msg) return;
    if (showSpinner) {
      const sp = document.createElement('span');
      sp.className = 'spinner';
      sp.setAttribute('aria-hidden', 'true');
      statusEl.appendChild(sp);
    }
    const span = document.createElement('span');
    span.textContent = msg;
    statusEl.appendChild(span);
  }

  function setPasswordVisibility(show) {
    passwordInput.type = show ? 'text' : 'password';
    confirmPasswordInput.type = show ? 'text' : 'password';
    togglePwBtn.setAttribute('aria-pressed', String(show));
    togglePwBtn.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
    eyeOpen.classList.toggle('hidden', show);
    eyeClosed.classList.toggle('hidden', !show);
  }

  function clearPassphraseInputs() {
    passwordInput.value = '';
    confirmPasswordInput.value = '';
    setPasswordVisibility(false);
    strengthRow.classList.remove('visible');
    strengthFill.style.width = '0%';
    strengthLabel.textContent = '';
    pwHint.classList.remove('visible');
    pwHint.textContent = '';
    confirmHint.classList.remove('visible');
    confirmHint.textContent = '';
  }

  function updateStrengthUI() {
    const pw = passwordInput.value;
    if (!pw) {
      strengthRow.classList.remove('visible');
      pwHint.classList.remove('visible');
      pwHint.textContent = '';
      return;
    }
    const res = Sanitize.evaluatePassphrase(pw);
    strengthRow.classList.add('visible');
    strengthFill.style.width = res.pct + '%';
    strengthFill.style.backgroundColor = res.color;
    strengthLabel.textContent = res.label;
    strengthLabel.style.color = res.color;

    const notes = [];
    if (pw !== pw.trim()) {
      notes.push('Starts or ends with a space.');
    }
    if (res.score <= 1) {
      notes.push('Weak passphrase — use 12+ random characters or a multi-word passphrase.');
    }
    if (notes.length > 0) {
      pwHint.textContent = notes.join(' ');
      pwHint.classList.add('visible');
    } else {
      pwHint.classList.remove('visible');
      pwHint.textContent = '';
    }
  }

  function updateConfirmHint() {
    const cpw = confirmPasswordInput.value;
    if (!cpw) {
      confirmHint.classList.remove('visible');
      confirmHint.textContent = '';
      return;
    }
    if (passwordInput.value !== cpw) {
      confirmHint.textContent = 'Passphrases do not match.';
      confirmHint.classList.add('visible');
    } else {
      confirmHint.classList.remove('visible');
      confirmHint.textContent = '';
    }
  }

  function showCompatWarning() {
    if (!CryptoEngine || !CryptoEngine.isCryptoSupported()) {
      const scheme = location.protocol;
      let tip = 'Open this page in a modern browser (Chrome, Edge, Firefox, or Safari) over HTTPS or localhost.';
      if (scheme === 'content:' || scheme === 'file:') {
        tip = 'Your browser blocked Web Crypto on ' + scheme + ' links. Host over HTTPS or localhost for full compatibility.';
      }
      compatBanner.textContent = 'Web Crypto API is unavailable in this browser context. ' + tip;
      compatBanner.className = 'banner error visible';
    }
  }

  function clearLastResult() {
    if (revokeTimer) {
      clearTimeout(revokeTimer);
      revokeTimer = null;
    }
    if (lastResult) {
      if (lastResult.url) {
        try { URL.revokeObjectURL(lastResult.url); } catch (_) {}
      }
      lastResult.blob = null;
      lastResult.fileObj = null;
      lastResult.url = null;
    }
    lastResult = null;
    resultPanel.classList.remove('visible');
    resultInfo.textContent = '';
    dangerNote.classList.remove('visible');
    dangerNote.textContent = '';
    shareBtn.classList.add('hidden');
  }

  function updateFileUI(file) {
    selectedFile = file || null;
    if (!selectedFile) {
      dropTitle.textContent = 'Tap to choose or drop a file';
      dropMeta.textContent = 'Any file type • Processed entirely on this device';
      fileActions.classList.remove('visible');
      sizeHint.classList.remove('visible');
      sizeHint.textContent = '';
      return;
    }

    dropTitle.textContent = Sanitize.sanitizeFilename(selectedFile.name || 'Unnamed file');
    dropMeta.textContent = Sanitize.formatBytes(selectedFile.size) + (selectedFile.type ? ' • ' + selectedFile.type : '');
    fileActions.classList.add('visible');

    const warnLimit = isMobileDevice() ? MOBILE_LARGE_FILE_BYTES : LARGE_FILE_BYTES;
    if (selectedFile.size > warnLimit) {
      sizeHint.textContent = 'Large file (' + Sanitize.formatBytes(selectedFile.size) + '): processing runs in memory and may be slow on low-RAM devices.';
      sizeHint.classList.add('visible');
    } else {
      sizeHint.classList.remove('visible');
      sizeHint.textContent = '';
    }
  }

  function setBusy(busy, showCancel) {
    isBusy = busy;
    encBtn.disabled = busy;
    decBtn.disabled = busy;
    fileInput.disabled = busy;
    clearFileBtn.disabled = busy;
    passwordInput.disabled = busy;
    confirmPasswordInput.disabled = busy;
    togglePwBtn.disabled = busy;
    clearPwToggle.disabled = busy;
    cancelBtn.classList.toggle('hidden', !(busy && showCancel));
  }

  async function readFileAsArrayBuffer(file) {
    if (typeof file.arrayBuffer === 'function') {
      return await file.arrayBuffer();
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error || new Error('Could not read file.'));
      reader.readAsArrayBuffer(file);
    });
  }

  function canShareFile(fileObj) {
    if (!fileObj || typeof navigator.share !== 'function' || typeof navigator.canShare !== 'function') {
      return false;
    }
    try {
      return navigator.canShare({ files: [fileObj] });
    } catch (_) {
      return false;
    }
  }

  function triggerDownload(url, filename) {
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      if (a.parentNode) a.parentNode.removeChild(a);
    }, 200);
  }

  function prepareResult(blob, filename, mode) {
    clearLastResult();
    const url = URL.createObjectURL(blob);

    let fileObj = null;
    if (typeof File === 'function') {
      try {
        fileObj = new File([blob], filename, { type: 'application/octet-stream' });
      } catch (_) {
        fileObj = null;
      }
    }

    lastResult = { blob: blob, url: url, filename: filename, fileObj: fileObj };

    resultInfo.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = filename;
    resultInfo.appendChild(document.createTextNode('Ready: '));
    resultInfo.appendChild(strong);
    resultInfo.appendChild(document.createTextNode(' (' + Sanitize.formatBytes(blob.size) + ')'));

    if (mode === 'decrypt' && Sanitize.isRiskyExtension(filename)) {
      dangerNote.textContent = 'Caution: This decrypted file has an executable or script extension. Only open it if you fully trust its source.';
      dangerNote.classList.add('visible');
    } else {
      dangerNote.classList.remove('visible');
      dangerNote.textContent = '';
    }

    shareBtn.classList.toggle('hidden', !canShareFile(fileObj));
    resultPanel.classList.add('visible');

    revokeTimer = setTimeout(() => {
      if (lastResult && lastResult.url === url) {
        try { URL.revokeObjectURL(url); } catch (_) {}
        lastResult.url = null;
      }
    }, REVOKE_DELAY_MS);
  }

  function ensureResultUrl() {
    if (!lastResult || !lastResult.blob) return null;
    if (!lastResult.url) {
      lastResult.url = URL.createObjectURL(lastResult.blob);
    }
    return lastResult.url;
  }

  function canUseWorker() {
    return typeof Worker === 'function' && (location.protocol === 'https:' || location.protocol === 'http:');
  }

  function runInWorker(mode, buffer, password) {
    return new Promise((resolve, reject) => {
      const worker = new Worker('src/crypto-worker.js');
      const jobId = ++activeJobId;
      activeWorker = worker;

      const cleanup = () => {
        if (activeWorker === worker) activeWorker = null;
        worker.terminate();
      };

      worker.onmessage = (event) => {
        const data = event.data || {};
        if (data.id !== jobId) return;
        cleanup();
        if (data.ok) {
          resolve({ buffer: data.buffer, formatLabel: data.formatLabel });
        } else {
          const e = new Error((data.error && data.error.message) || 'Worker crypto error');
          if (data.error && data.error.name) e.name = data.error.name;
          if (data.error && data.error.code) e.code = data.error.code;
          reject(e);
        }
      };

      worker.onerror = (err) => {
        cleanup();
        reject(new Error((err && err.message) || 'Background worker failed.'));
      };

      worker.postMessage(
        { id: jobId, mode: mode, buffer: buffer, password: password },
        [buffer]
      );
    });
  }

  async function processFile(mode) {
    if (isBusy) return;

    const file = selectedFile || (fileInput.files && fileInput.files[0]);
    const rawPassword = passwordInput.value;

    if (!file) {
      setStatus('Please select a file first.', 'error', false);
      return;
    }
    if (!rawPassword) {
      setStatus('Please enter a passphrase.', 'error', false);
      passwordInput.focus();
      return;
    }
    if (mode === 'encrypt') {
      const confirmPw = confirmPasswordInput.value;
      if (!confirmPw) {
        setStatus('Please confirm your passphrase before encrypting to prevent typos.', 'error', false);
        confirmPasswordInput.focus();
        return;
      }
      if (rawPassword !== confirmPw) {
        setStatus('Passphrases do not match. Please re-check both fields.', 'error', false);
        confirmPasswordInput.focus();
        return;
      }
    }
    if (!CryptoEngine || !CryptoEngine.isCryptoSupported()) {
      setStatus('Web Crypto API is unavailable in this browser context. See the notice above.', 'error', false);
      return;
    }

    clearLastResult();
    setPasswordVisibility(false);
    const useWorker = canUseWorker();
    setBusy(true, useWorker);
    const startTime = performance.now();

    try {
      setStatus(
        mode === 'encrypt'
          ? 'Deriving key & encrypting...'
          : 'Deriving key & decrypting...',
        'info',
        true
      );

      let fileBuffer = await readFileAsArrayBuffer(file);
      let result;

      if (useWorker) {
        try {
          result = await runInWorker(mode, fileBuffer, rawPassword);
        } catch (workerErr) {
          // If worker was cancelled by user, rethrow immediately
          if (workerErr && workerErr.code === 'CANCELLED') throw workerErr;
          throw workerErr;
        }
      } else {
        await new Promise((r) => setTimeout(r, 20));
        result = mode === 'encrypt'
          ? await CryptoEngine.encryptBuffer(fileBuffer, rawPassword)
          : await CryptoEngine.decryptBuffer(fileBuffer, rawPassword);
      }

      fileBuffer = null;

      const outName = mode === 'encrypt'
        ? Sanitize.getEncryptFilename(file.name)
        : Sanitize.getDecryptFilename(file.name);

      const blob = new Blob([result.buffer], { type: 'application/octet-stream' });
      prepareResult(blob, outName, mode);

      if (clearPwToggle.checked) {
        clearPassphraseInputs();
      }

      const secs = ((performance.now() - startTime) / 1000).toFixed(1);
      triggerDownload(lastResult.url, outName);

      setStatus(
        (mode === 'encrypt' ? 'Encrypted' : 'Decrypted') +
        ' (' + result.formatLabel + ') in ' + secs + 's. If the download did not start automatically, tap "Save File" below.',
        'success',
        false
      );
    } catch (err) {
      if (err && err.code === 'CANCELLED') {
        setStatus('Operation cancelled.', 'info', false);
      } else if (err && (err.code === 'FILE_TOO_SMALL' || err.code === 'UNSUPPORTED_VERSION' || err.code === 'INVALID_HEADER')) {
        setStatus(err.message, 'error', false);
      } else if (err && (err.name === 'QuotaExceededError' || /memory|allocation/i.test(err.message || ''))) {
        setStatus('Not enough memory on this device to process this file.', 'error', false);
      } else if (mode === 'decrypt') {
        setStatus('Decryption failed: Wrong passphrase or corrupted/tampered file.', 'error', false);
      } else {
        setStatus('Encryption error: ' + (err && err.message ? err.message : 'Unknown error'), 'error', false);
      }
    } finally {
      setBusy(false, false);
    }
  }

  cancelBtn.addEventListener('click', () => {
    if (activeWorker) {
      activeWorker.terminate();
      activeWorker = null;
      activeJobId++;
      setBusy(false, false);
      setStatus('Operation cancelled.', 'info', false);
    }
  });

  fileInput.addEventListener('change', () => {
    const f = fileInput.files && fileInput.files[0];
    updateFileUI(f || null);
    if (f) setStatus('', '', false);
    clearLastResult();
  });

  clearFileBtn.addEventListener('click', () => {
    fileInput.value = '';
    updateFileUI(null);
    clearLastResult();
    setStatus('', '', false);
  });

  ['dragenter', 'dragover'].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (!isBusy) dropZone.classList.add('drag-over');
    });
  });

  ['dragleave', 'drop'].forEach((evt) => {
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.remove('drag-over');
    });
  });

  dropZone.addEventListener('drop', (e) => {
    if (isBusy) return;
    const dt = e.dataTransfer;
    if (dt && dt.files && dt.files.length > 0) {
      const dropped = dt.files[0];
      try {
        const transfer = new DataTransfer();
        transfer.items.add(dropped);
        fileInput.files = transfer.files;
      } catch (_) {}
      updateFileUI(dropped);
      clearLastResult();
      setStatus('', '', false);
    }
  });

  togglePwBtn.addEventListener('click', () => {
    setPasswordVisibility(passwordInput.type === 'password');
  });

  passwordInput.addEventListener('input', () => {
    updateStrengthUI();
    updateConfirmHint();
  });

  confirmPasswordInput.addEventListener('input', updateConfirmHint);

  encBtn.addEventListener('click', () => processFile('encrypt'));
  decBtn.addEventListener('click', () => processFile('decrypt'));

  downloadAgainBtn.addEventListener('click', () => {
    if (!lastResult) return;
    const url = ensureResultUrl();
    if (url) triggerDownload(url, lastResult.filename);
  });

  shareBtn.addEventListener('click', async () => {
    if (!lastResult || !lastResult.fileObj) return;
    try {
      await navigator.share({
        files: [lastResult.fileObj],
        title: lastResult.filename
      });
    } catch (err) {
      if (err && err.name !== 'AbortError') {
        setStatus('Share failed. Use "Save File" instead.', 'error', false);
      }
    }
  });

  wipeResultBtn.addEventListener('click', () => {
    clearLastResult();
    setStatus('Cleared processed file from memory.', 'info', false);
  });

  window.addEventListener('pagehide', () => {
    if (activeWorker) {
      activeWorker.terminate();
      activeWorker = null;
    }
    clearLastResult();
    clearPassphraseInputs();
  });

  // Register offline-first Service Worker when served over HTTPS or localhost
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }

  showCompatWarning();
})();
