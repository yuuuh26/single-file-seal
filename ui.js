(function () {
  'use strict';

  const App = window.SealApp;
  const { buildMeta, limits, names, passwordGen, state: stateMod, fileIo, crypto: cryptoMod } = App;

  const THEME_STORAGE_KEY = 'single-file-seal:theme';
  const FIRST_RELOAD_KEY = 'single-file-seal:first-reload';

  const STAGE_LABELS = {
    encrypt: {
      reading: '読み込み中',
      kdf: '鍵を作成中',
      encrypt: '暗号化中',
      'verify-kdf': '保存前の確認中（鍵を再作成）',
      'verify-decrypt': '保存前の確認中（復号）',
      'verify-compare': '保存前の確認中（原本と照合）',
    },
    decrypt: {
      reading: '読み込み中',
      format: '形式確認中',
      kdf: '鍵を作成中',
      decrypt: '認証と復号中',
      inner: '名前とサイズ確認中',
    },
  };

  // DOM references
  const els = {
    themeToggle: document.getElementById('theme-toggle'),
    themeNote: document.getElementById('theme-note'),
    readinessBanner: document.getElementById('readiness-banner'),
    readinessText: document.getElementById('readiness-text'),
    readinessRetry: document.getElementById('readiness-retry'),
    updateBanner: document.getElementById('update-banner'),

    tabEncrypt: document.getElementById('tab-encrypt'),
    tabDecrypt: document.getElementById('tab-decrypt'),

    dropZone: document.getElementById('drop-zone'),
    fileInput: document.getElementById('file-input'),
    pickFileBtn: document.getElementById('pick-file-btn'),
    fileError: document.getElementById('file-error'),
    selectedFileBox: document.getElementById('selected-file-box'),
    selectedFileName: document.getElementById('selected-file-name'),
    selectedFileSize: document.getElementById('selected-file-size'),
    selectedFileTier: document.getElementById('selected-file-tier'),

    passphraseSection: document.getElementById('passphrase-section'),
    passphraseLabel: document.getElementById('passphrase-label'),
    passphraseInput: document.getElementById('passphrase-input'),
    confirmWrap: document.getElementById('confirm-wrap'),
    confirmInput: document.getElementById('confirm-input'),
    passphraseWarning: document.getElementById('passphrase-warning'),
    passphraseError: document.getElementById('passphrase-error'),
    encryptReminder: document.getElementById('encrypt-reminder'),

    runBtn: document.getElementById('run-btn'),
    cancelBtn: document.getElementById('cancel-btn'),

    runningPanel: document.getElementById('running-panel'),
    runningStageText: document.getElementById('running-stage-text'),

    savePanel: document.getElementById('save-panel'),
    saveHeading: document.getElementById('save-heading'),
    saveDecryptNotice: document.getElementById('save-decrypt-notice'),
    saveName: document.getElementById('save-name'),
    saveSize: document.getElementById('save-size'),
    saveNameReasons: document.getElementById('save-name-reasons'),
    saveDuplicateHint: document.getElementById('save-duplicate-hint'),
    downloadBtn: document.getElementById('download-btn'),
    discardBtn: document.getElementById('discard-btn'),

    handoffPanel: document.getElementById('handoff-panel'),
    handoffText: document.getElementById('handoff-text'),
    errorPanel: document.getElementById('error-panel'),
    errorText: document.getElementById('error-text'),

    // Password generator
    genSection: document.getElementById('generator-section'),
    genLength: document.getElementById('gen-length'),
    genUpper: document.getElementById('gen-upper'),
    genLower: document.getElementById('gen-lower'),
    genDigits: document.getElementById('gen-digits'),
    genSymbols: document.getElementById('gen-symbols'),
    genExcludeAmbiguous: document.getElementById('gen-exclude-ambiguous'),
    genLeading4Digits: document.getElementById('gen-leading4-digits'),
    genRunBtn: document.getElementById('gen-run-btn'),
    genWarning: document.getElementById('gen-warning'),
    genError: document.getElementById('gen-error'),
    genOutputWrap: document.getElementById('gen-output-wrap'),
    genOutput: document.getElementById('gen-output'),
    genCopyBtn: document.getElementById('gen-copy-btn'),
    genInsertBtn: document.getElementById('gen-insert-btn'),
    genFeedback: document.getElementById('gen-feedback'),

    // Info
    infoVersion: document.getElementById('info-version'),
    infoReadiness: document.getElementById('info-readiness'),
    publicUrlInput: document.getElementById('public-url-input'),
    publicUrlCopyBtn: document.getElementById('public-url-copy-btn'),
    publicUrlFeedback: document.getElementById('public-url-feedback'),
  };

  // Runtime mutable state (sensitive items kept strictly outside state machine and wiped aggressively)
  const sm = stateMod.createAppStateMachine();
  const downloader = fileIo.createDownloadController();

  let selectedFileObj = null;
  let activeWorker = null;
  let pendingOutputBytes = null; // Uint8Array only while awaiting_save
  let pendingOutputJobId = null;
  let pendingOutputMode = null;
  let generatedPassword = null; // memory only, wiped on tab/option/regenerate/run/hide/leave
  let swPresentCount = null;
  let swReverifiedCount = null;
  let swTotalCount = null;
  let isHandingOff = false;
  let readinessInitGen = 0;
  let activeInitCancel = null;
  const watchedRegistrations = new WeakSet();
  const SW_READY_TIMEOUT_MS = 15000;

  // --- Theme management (dark default regardless of OS, light optional) ---
  function applyTheme(theme) {
    const valid = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', valid);
    els.themeToggle.textContent = valid === 'dark' ? 'ライト表示に切替' : 'ダーク表示に切替';
    els.themeToggle.setAttribute('aria-pressed', valid === 'light' ? 'true' : 'false');
    return valid;
  }

  function loadInitialTheme() {
    let saved = 'dark';
    try {
      const v = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (v === 'light' || v === 'dark') {
        saved = v;
      }
    } catch (_) {
      saved = 'dark';
    }
    applyTheme(saved);
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    const next = current === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    els.themeNote.textContent = '';
    els.themeNote.hidden = true;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch (_) {
      els.themeNote.textContent = '色調設定を端末に保存できないため、この画面のみ切り替えました';
      els.themeNote.hidden = false;
    }
  }

  // --- Sensitive cleanup helpers ---
  function clearPassphraseInputs() {
    els.passphraseInput.value = '';
    els.confirmInput.value = '';
    els.passphraseError.textContent = '';
    els.passphraseError.hidden = true;
    els.passphraseWarning.textContent = '';
    els.passphraseWarning.hidden = true;
  }

  function clearPendingOutput() {
    if (pendingOutputBytes) {
      cryptoMod.zeroize(pendingOutputBytes);
      pendingOutputBytes = null;
    }
    pendingOutputJobId = null;
    pendingOutputMode = null;
  }

  function terminateActiveWorker() {
    if (activeWorker) {
      try {
        activeWorker.terminate();
      } catch (_) {
        // ignore
      }
      activeWorker = null;
    }
  }

  function clearGeneratedPassword(keepFeedback) {
    generatedPassword = null;
    els.genOutput.textContent = '';
    els.genOutputWrap.hidden = true;
    els.genCopyBtn.disabled = true;
    els.genInsertBtn.disabled = true;
    if (!keepFeedback) {
      els.genFeedback.textContent = '';
      els.genFeedback.hidden = true;
    }
  }

  function clearFileInput() {
    selectedFileObj = null;
    els.fileInput.value = '';
    els.fileError.textContent = '';
    els.fileError.hidden = true;
  }

  // Single unified disposal function for selection/transient secrets (M1)
  function clearSelectionAndPendingData() {
    clearPassphraseInputs();
    clearPendingOutput();
    clearFileInput();
  }

  function wipeAllTransientForBackground() {
    if (isHandingOff) {
      return;
    }
    terminateActiveWorker();
    clearSelectionAndPendingData();
    clearGeneratedPassword(false);
    sm.resetForBackgroundOrLeave();
  }

  // --- Readiness & Service Worker lifecycle (DESIGN.md 1.2, M4, m2) ---
  function formatReadinessSummary(present, reverified, total) {
    const totalMiB = limits.ceilMiB1(buildMeta.TOTAL_BYTES);
    const cryptoMiB = limits.ceilMiB1(buildMeta.CRYPTO_BYTES);
    const hasValidTotal = Number.isInteger(total) && total > 0;
    const parts = [];
    if (typeof present === 'number') {
      parts.push(
        hasValidTotal
          ? `キャッシュ存在 ${present}/${total} 件`
          : `キャッシュ存在 ${present} 件`
      );
    }
    if (typeof reverified === 'number') {
      parts.push(
        hasValidTotal
          ? `再照合済み ${reverified}/${total} 件`
          : `再照合済み ${reverified} 件`
      );
    }
    if (parts.length === 0) {
      return `初回準備 約${totalMiB} MiB（うち暗号処理用${cryptoMiB} MiB）／キャッシュ状態未確認`;
    }
    return `初回準備 約${totalMiB} MiB（うち暗号処理用${cryptoMiB} MiB）／${parts.join('・')}`;
  }

  // Strict readiness parser: requires every mandatory field to exist with valid type/value in the SW response itself (m2, m4)
  function parseSwReadinessStatus(swStatus) {
    if (!swStatus || typeof swStatus !== 'object') {
      return {
        validBuild: false,
        presentCount: null,
        reverifiedCount: null,
        totalCount: null,
        isComplete: false,
      };
    }
    const hasOwn = (key) => Object.prototype.hasOwnProperty.call(swStatus, key);
    const validBuild = hasOwn('buildId') && swStatus.buildId === buildMeta.BUILD_ID;
    if (!validBuild) {
      return {
        validBuild: false,
        presentCount: null,
        reverifiedCount: null,
        totalCount: null,
        isComplete: false,
      };
    }
    const totalCount =
      hasOwn('totalCount') &&
      Number.isInteger(swStatus.totalCount) &&
      swStatus.totalCount > 0
        ? swStatus.totalCount
        : null;
    const presentCount =
      hasOwn('presentCount') &&
      Number.isInteger(swStatus.presentCount) &&
      swStatus.presentCount >= 0 &&
      (totalCount === null || swStatus.presentCount <= totalCount)
        ? swStatus.presentCount
        : null;
    const reverifiedCount =
      hasOwn('reverifiedCount') &&
      Number.isInteger(swStatus.reverifiedCount) &&
      swStatus.reverifiedCount >= 0 &&
      (totalCount === null || swStatus.reverifiedCount <= totalCount)
        ? swStatus.reverifiedCount
        : null;
    const isComplete =
      validBuild &&
      hasOwn('allVerified') &&
      swStatus.allVerified === true &&
      hasOwn('rootVerified') &&
      swStatus.rootVerified === true &&
      totalCount !== null &&
      totalCount === buildMeta.ASSET_COUNT &&
      presentCount !== null &&
      presentCount === totalCount &&
      reverifiedCount !== null &&
      reverifiedCount === totalCount;

    return {
      validBuild,
      presentCount,
      reverifiedCount,
      totalCount,
      isComplete,
    };
  }

  // Shared count updater for both initial readiness check and worker.onerror path (m4)
  function applySwReadinessCounts(parsed) {
    if (!parsed || !parsed.validBuild) {
      swPresentCount = null;
      swReverifiedCount = null;
      swTotalCount = null;
      return;
    }
    swPresentCount = parsed.presentCount;
    swReverifiedCount = parsed.reverifiedCount;
    swTotalCount = parsed.totalCount;
  }

  function querySwStatus(controller) {
    return new Promise((resolve) => {
      const ch = new MessageChannel();
      const timer = setTimeout(() => resolve(null), 5000);
      ch.port1.onmessage = (ev) => {
        clearTimeout(timer);
        resolve(ev.data || null);
      };
      try {
        controller.postMessage({ type: 'GET_STATUS' }, [ch.port2]);
      } catch (_) {
        clearTimeout(timer);
        resolve(null);
      }
    });
  }

  function requestSwReprepare(controller) {
    return new Promise((resolve) => {
      const ch = new MessageChannel();
      const timer = setTimeout(() => resolve(null), 20000);
      ch.port1.onmessage = (ev) => {
        clearTimeout(timer);
        resolve(ev.data || null);
      };
      try {
        controller.postMessage({ type: 'REPREPARE' }, [ch.port2]);
      } catch (_) {
        clearTimeout(timer);
        resolve(null);
      }
    });
  }

  function probeWorkerWasm() {
    return new Promise((resolve) => {
      let w;
      try {
        w = new Worker('./job.worker.js?v=' + encodeURIComponent(buildMeta.BUILD_ID));
      } catch (_) {
        resolve(false);
        return;
      }
      const timer = setTimeout(() => {
        try {
          w.terminate();
        } catch (_) {}
        resolve(false);
      }, 10000);

      w.onmessage = (ev) => {
        clearTimeout(timer);
        try {
          w.terminate();
        } catch (_) {}
        resolve(Boolean(ev.data && ev.data.type === 'pong-wasm' && ev.data.ok));
      };
      w.onerror = () => {
        clearTimeout(timer);
        try {
          w.terminate();
        } catch (_) {}
        resolve(false);
      };
      try {
        w.postMessage({ type: 'ping-wasm' });
      } catch (_) {
        clearTimeout(timer);
        try {
          w.terminate();
        } catch (_) {}
        resolve(false);
      }
    });
  }

  function watchRegistrationUpdates(reg) {
    if (!reg || watchedRegistrations.has(reg)) {
      if (reg && reg.waiting) {
        els.updateBanner.hidden = false;
      }
      return;
    }
    watchedRegistrations.add(reg);
    if (reg.waiting) {
      els.updateBanner.hidden = false;
    }
    reg.addEventListener('updatefound', () => {
      const nw = reg.installing;
      if (!nw) return;
      nw.addEventListener('statechange', () => {
        if (nw.state === 'installed' && navigator.serviceWorker.controller) {
          // New build is waiting; never force activation or auto-reload (DESIGN.md 1.2)
          els.updateBanner.hidden = false;
        }
      });
    });
  }

  // Bounded activation waiter: detects installing -> redundant and cancels cleanly with the shared registration deadline (M4)
  function waitForServiceWorkerActivation(reg, isStale, cancelCallbacks) {
    if (reg && reg.active && reg.active.state === 'activated') {
      return Promise.resolve(reg.active);
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      const cleanups = [];

      function cleanup() {
        while (cleanups.length > 0) {
          const fn = cleanups.pop();
          try {
            fn();
          } catch (_) {}
        }
        if (cancelCallbacks) {
          const idx = cancelCallbacks.indexOf(onExternalCancel);
          if (idx !== -1) cancelCallbacks.splice(idx, 1);
        }
      }

      function finishResolve(worker) {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(worker);
      }

      function finishReject(err) {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      }

      function onExternalCancel() {
        finishReject(new Error('SW_INIT_STALE'));
      }

      if (cancelCallbacks) {
        cancelCallbacks.push(onExternalCancel);
      }

      function observeWorker(worker) {
        if (!worker || settled) return;
        if (worker.state === 'activated') {
          finishResolve(worker);
          return;
        }
        if (worker.state === 'redundant') {
          if (reg && reg.active && reg.active.state === 'activated') {
            finishResolve(reg.active);
          } else {
            finishReject(new Error('SW_INSTALL_FAILED'));
          }
          return;
        }
        const onStateChange = () => {
          if (settled) return;
          if (isStale()) {
            finishReject(new Error('SW_INIT_STALE'));
            return;
          }
          if (worker.state === 'activated') {
            finishResolve(worker);
          } else if (worker.state === 'redundant') {
            if (reg && reg.active && reg.active.state === 'activated') {
              finishResolve(reg.active);
            } else {
              finishReject(new Error('SW_INSTALL_FAILED'));
            }
          }
        };
        if (typeof worker.addEventListener === 'function') {
          worker.addEventListener('statechange', onStateChange);
          cleanups.push(() => {
            if (typeof worker.removeEventListener === 'function') {
              worker.removeEventListener('statechange', onStateChange);
            }
          });
        }
      }

      if (reg) {
        if (reg.active) observeWorker(reg.active);
        if (reg.installing) observeWorker(reg.installing);
        if (reg.waiting) observeWorker(reg.waiting);

        if (typeof reg.addEventListener === 'function') {
          const onUpdateFound = () => {
            if (settled) return;
            if (isStale()) {
              finishReject(new Error('SW_INIT_STALE'));
              return;
            }
            if (reg.installing) {
              observeWorker(reg.installing);
            }
          };
          reg.addEventListener('updatefound', onUpdateFound);
          cleanups.push(() => {
            if (typeof reg.removeEventListener === 'function') {
              reg.removeEventListener('updatefound', onUpdateFound);
            }
          });
        }
      }

      if (navigator.serviceWorker && navigator.serviceWorker.ready && typeof navigator.serviceWorker.ready.then === 'function') {
        navigator.serviceWorker.ready.then(
          (readyReg) => {
            if (settled || isStale()) return;
            if (readyReg && readyReg.active) {
              finishResolve(readyReg.active);
            }
          },
          () => {
            // Handled via worker state transitions or timeout
          }
        );
      }
    });
  }

  async function initializeReadiness(isRetry) {
    if (activeInitCancel) {
      activeInitCancel();
      activeInitCancel = null;
    }

    const myInitGen = ++readinessInitGen;
    const isStale = () => myInitGen !== readinessInitGen;

    sm.setReady(
      'initializing',
      formatReadinessSummary(swPresentCount, swReverifiedCount, swTotalCount)
    );
    els.readinessRetry.hidden = true;

    if (!('serviceWorker' in navigator)) {
      sm.setReady(
        'not_ready',
        'このブラウザではオフライン準備（Service Worker）が利用できません。対応ブラウザで開いてください'
      );
      els.readinessRetry.hidden = false;
      return;
    }

    if (isRetry) {
      try {
        window.sessionStorage.removeItem(FIRST_RELOAD_KEY);
      } catch (_) {}
    }

    // Registration, conditional update, and activation share a single deadline starting at register() (M4)
    let regPhaseSettled = false;
    let regDeadlineExpired = false;
    let regTimer = null;
    const cancelCallbacks = [];

    function cleanupRegPhase() {
      regPhaseSettled = true;
      if (regTimer !== null) {
        clearTimeout(regTimer);
        regTimer = null;
      }
      while (cancelCallbacks.length > 0) {
        const fn = cancelCallbacks.pop();
        try {
          fn();
        } catch (_) {}
      }
      if (activeInitCancel === cancelThisInit) {
        activeInitCancel = null;
      }
    }

    function cancelThisInit() {
      cleanupRegPhase();
    }
    activeInitCancel = cancelThisInit;

    regTimer = setTimeout(() => {
      if (regPhaseSettled || isStale()) return;
      regDeadlineExpired = true;
      // Invalidate this initialization generation before entering retry state so stale completions cannot mutate UI
      readinessInitGen++;
      cleanupRegPhase();
      sm.setReady('not_ready', '準備が終わっていません。通信できる場所で再試行してください');
      els.readinessRetry.hidden = false;
    }, SW_READY_TIMEOUT_MS);

    function raceWithRegDeadline(promise) {
      if (regDeadlineExpired || isStale()) {
        return Promise.reject(new Error('SW_INIT_STALE'));
      }
      return new Promise((resolve, reject) => {
        let settled = false;
        const onCancel = () => {
          if (settled) return;
          settled = true;
          reject(new Error(regDeadlineExpired ? 'SW_READY_TIMEOUT' : 'SW_INIT_STALE'));
        };
        cancelCallbacks.push(onCancel);
        Promise.resolve(promise).then(
          (val) => {
            if (settled) return;
            settled = true;
            const idx = cancelCallbacks.indexOf(onCancel);
            if (idx !== -1) cancelCallbacks.splice(idx, 1);
            resolve(val);
          },
          (err) => {
            if (settled) return;
            settled = true;
            const idx = cancelCallbacks.indexOf(onCancel);
            if (idx !== -1) cancelCallbacks.splice(idx, 1);
            reject(err);
          }
        );
      });
    }

    try {
      const reg = await raceWithRegDeadline(
        navigator.serviceWorker.register('./sw.js', {
          scope: './',
          updateViaCache: 'none',
        })
      );
      if (isStale()) return;
      watchRegistrationUpdates(reg);

      if (isRetry && !reg.active && !reg.installing && typeof reg.update === 'function') {
        try {
          await raceWithRegDeadline(reg.update());
        } catch (_) {
          if (isStale() || regDeadlineExpired) return;
          // Non-timeout update error: proceed to activation check / failure handling
        }
        if (isStale()) return;
      }

      await raceWithRegDeadline(waitForServiceWorkerActivation(reg, isStale, cancelCallbacks));
      if (isStale()) return;
      cleanupRegPhase();

      // On first install, reload ONCE before allowing user input so the active SW controls this page
      if (!navigator.serviceWorker.controller) {
        let alreadyReloaded = false;
        try {
          alreadyReloaded = window.sessionStorage.getItem(FIRST_RELOAD_KEY) === buildMeta.BUILD_ID;
        } catch (_) {}
        if (!alreadyReloaded) {
          try {
            window.sessionStorage.setItem(FIRST_RELOAD_KEY, buildMeta.BUILD_ID);
          } catch (_) {}
          window.location.reload();
          return;
        }
        sm.setReady('not_ready', '準備が終わっていません。通信できる場所で再試行してください');
        els.readinessRetry.hidden = false;
        return;
      }

      if (isRetry) {
        await requestSwReprepare(navigator.serviceWorker.controller);
        if (isStale()) return;
      }

      const swStatus = await querySwStatus(navigator.serviceWorker.controller);
      if (isStale()) return;
      const parsed = parseSwReadinessStatus(swStatus);
      applySwReadinessCounts(parsed);
      if (!parsed.validBuild) {
        sm.setReady(
          'not_ready',
          '画面とキャッシュの版が一致していません。すべてのタブを閉じて開き直すか、再試行してください'
        );
        els.readinessRetry.hidden = false;
        return;
      }

      if (!parsed.isComplete) {
        sm.setReady(
          'not_ready',
          '準備が終わっていません。通信できる場所で再試行してください（' +
            formatReadinessSummary(swPresentCount, swReverifiedCount, swTotalCount) +
            '）'
        );
        els.readinessRetry.hidden = false;
        return;
      }

      const wasmOk = await probeWorkerWasm();
      if (isStale()) return;
      if (!wasmOk) {
        sm.setReady(
          'not_ready',
          '暗号処理を準備できません。通信できる場所で再試行するか、アプリを開き直してください'
        );
        els.readinessRetry.hidden = false;
        return;
      }

      try {
        window.sessionStorage.removeItem(FIRST_RELOAD_KEY);
      } catch (_) {}

      sm.setReady(
        'ready',
        formatReadinessSummary(swPresentCount, swReverifiedCount, swTotalCount)
      );
    } catch (_) {
      cleanupRegPhase();
      if (isStale()) return;
      sm.setReady('not_ready', '準備が終わっていません。通信できる場所で再試行してください');
      els.readinessRetry.hidden = false;
    }
  }

  // --- Rendering ---
  function focusElement(el) {
    if (!el) return;
    if (!el.hasAttribute('tabindex')) {
      el.setAttribute('tabindex', '-1');
    }
    el.focus();
  }

  function render(s) {
    const isReady = s.ready === 'ready';
    const isRunning = s.phase === 'running';
    const isEncrypt = s.mode === 'encrypt';

    // Readiness banner
    els.readinessText.textContent =
      s.readyMessage || formatReadinessSummary(swPresentCount, swReverifiedCount, swTotalCount);
    els.readinessBanner.dataset.status = s.ready;
    els.infoReadiness.textContent =
      (isReady ? 'オフライン準備完了：' : '準備未完了：') +
      formatReadinessSummary(swPresentCount, swReverifiedCount, swTotalCount);

    // Tabs
    els.tabEncrypt.setAttribute('aria-selected', isEncrypt ? 'true' : 'false');
    els.tabDecrypt.setAttribute('aria-selected', !isEncrypt ? 'true' : 'false');
    els.tabEncrypt.classList.toggle('is-active', isEncrypt);
    els.tabDecrypt.classList.toggle('is-active', !isEncrypt);
    els.tabEncrypt.disabled = isRunning;
    els.tabDecrypt.disabled = isRunning;

    // File selection controls
    els.pickFileBtn.disabled = !isReady || isRunning;
    els.fileInput.disabled = !isReady || isRunning;
    els.dropZone.classList.toggle('is-disabled', !isReady || isRunning);

    // Selected file summary (m1: clear DOM text when panel is closed)
    if (s.fileMeta && (s.phase === 'selected' || s.phase === 'running')) {
      els.selectedFileBox.hidden = false;
      els.selectedFileName.textContent = s.fileMeta.displayName;
      els.selectedFileSize.textContent = limits.formatByteCount(s.fileMeta.byteLength);
      if (s.fileMeta.sizeTier === 'warn' && s.fileMeta.warningMessage) {
        els.selectedFileTier.textContent = '警告：' + s.fileMeta.warningMessage;
        els.selectedFileTier.className = 'status-badge is-warn';
      } else {
        els.selectedFileTier.textContent = '32 MiB以内（実機保証目標域）';
        els.selectedFileTier.className = 'status-badge is-ok';
      }
    } else {
      els.selectedFileBox.hidden = true;
      els.selectedFileName.textContent = '';
      els.selectedFileSize.textContent = '';
      els.selectedFileTier.textContent = '';
      els.selectedFileTier.className = 'status-badge';
    }

    // Passphrase section
    const showInput = isReady && s.phase === 'selected';
    els.passphraseSection.hidden = !showInput;
    els.passphraseInput.disabled = !showInput;
    els.confirmInput.disabled = !showInput || !isEncrypt;
    els.confirmWrap.hidden = !isEncrypt;
    els.encryptReminder.hidden = !isEncrypt;
    els.passphraseLabel.textContent = isEncrypt
      ? 'パスフレーズ（16文字以上・1行入力）'
      : 'パスフレーズ（復号用）';

    // Execute / Cancel buttons
    els.runBtn.hidden = !showInput;
    els.runBtn.disabled = !showInput;
    if (s.fileMeta && s.fileMeta.sizeTier === 'warn') {
      els.runBtn.textContent = '警告を確認して続ける';
    } else {
      els.runBtn.textContent = isEncrypt ? '暗号化して検証する' : '復号して確認する';
    }
    els.cancelBtn.hidden = !isRunning;
    els.cancelBtn.disabled = !isRunning;

    // Running panel (m1: clear DOM text when panel is closed)
    els.runningPanel.hidden = !isRunning;
    if (isRunning) {
      const modeMap = STAGE_LABELS[s.mode] || STAGE_LABELS.encrypt;
      els.runningStageText.textContent = modeMap[s.stage] || '処理中';
    } else {
      els.runningStageText.textContent = '';
    }

    // Awaiting save panel (m1: clear candidate name & duplicate example text when panel is closed)
    const isAwaitingSave = s.phase === 'awaiting_save' && s.saveMeta !== null;
    els.savePanel.hidden = !isAwaitingSave;
    if (isAwaitingSave) {
      const smeta = s.saveMeta;
      els.saveHeading.textContent =
        smeta.mode === 'encrypt'
          ? '元の名前と内容の一致を確認しました'
          : '認証と形式確認が完了しました';
      els.saveDecryptNotice.hidden = smeta.mode !== 'decrypt';
      els.saveName.textContent = smeta.candidateName;
      els.saveSize.textContent = limits.formatByteCount(smeta.byteLength);

      if (smeta.nameChanged && smeta.nameChangeReasons.length > 0) {
        els.saveNameReasons.hidden = false;
        els.saveNameReasons.textContent =
          '保存名を安全のため変更しました：' + smeta.nameChangeReasons.join('／');
      } else {
        els.saveNameReasons.hidden = true;
        els.saveNameReasons.textContent = '';
      }

      els.saveDuplicateHint.textContent =
        '同じ名前のファイルがある場合は上書きせず別名で保存してください（例：' +
        smeta.duplicateExample +
        '）';
      els.downloadBtn.disabled = false;
      els.discardBtn.disabled = false;
    } else {
      els.saveHeading.textContent = '';
      els.saveDecryptNotice.hidden = true;
      els.saveName.textContent = '';
      els.saveSize.textContent = '';
      els.saveNameReasons.hidden = true;
      els.saveNameReasons.textContent = '';
      els.saveDuplicateHint.textContent = '';
      els.downloadBtn.disabled = true;
      els.discardBtn.disabled = true;
    }

    // Handoff panel
    const isHandedOff = s.phase === 'handed_off' && Boolean(s.handoffMessage);
    els.handoffPanel.hidden = !isHandedOff;
    if (isHandedOff) {
      els.handoffText.textContent = s.handoffMessage;
    } else {
      els.handoffText.textContent = '';
    }

    // Error panel
    const isError = s.phase === 'error' && s.error !== null;
    els.errorPanel.hidden = !isError;
    if (isError) {
      const msg = s.error.message;
      const needsUnsavedPrefix =
        s.error.code !== 'CANCELLED' &&
        s.error.code !== 'SAVE_UNCERTAIN' &&
        !msg.includes('保存していません');
      els.errorText.textContent = needsUnsavedPrefix ? msg + '（保存していません）' : msg;
    } else {
      els.errorText.textContent = '';
    }

    // Password generator availability
    const genDisabled = isRunning;
    els.genLength.disabled = genDisabled;
    els.genUpper.disabled = genDisabled;
    els.genLower.disabled = genDisabled;
    els.genDigits.disabled = genDisabled;
    els.genSymbols.disabled = genDisabled;
    els.genExcludeAmbiguous.disabled = genDisabled;
    els.genLeading4Digits.disabled = genDisabled;
    els.genRunBtn.disabled = genDisabled;
    els.genCopyBtn.disabled = genDisabled || !generatedPassword;
    // "パスフレーズ欄へ入れる" is enabled ONLY on encrypt tab when a result exists
    els.genInsertBtn.disabled = genDisabled || !generatedPassword || !isEncrypt;
  }

  sm.subscribe(render);

  // --- File selection & drop handling (M1, M2) ---
  function rejectFileSelection(code, message, appendUnsaved, expectedGen) {
    const s = sm.getState();
    if (s.phase === 'running') return;
    if (expectedGen !== undefined && s.selectionGen !== expectedGen) return;

    // Single disposal path for passphrase inputs, File ref, and pendingOutputBytes (M1)
    clearSelectionAndPendingData();
    const accepted = sm.rejectSelection(code, message, expectedGen);
    if (!accepted) return;

    els.fileError.textContent = appendUnsaved ? message + '（保存していません）' : message;
    els.fileError.hidden = false;
    focusElement(els.fileError);
  }

  async function handleChosenFile(file) {
    const s = sm.getState();
    if (s.ready !== 'ready' || s.phase === 'running') return;

    // Advance selection generation and wipe prior inputs/pending output before async inspection (M1, M2)
    const myMode = s.mode;
    clearSelectionAndPendingData();
    const myGen = sm.beginSelection();
    if (myGen === null) return;

    const inspected = await fileIo.inspectSelectedFile(file, myMode);

    // Discard stale async result (both success and failure) if generation, mode, readiness, or phase changed (M2)
    const latest = sm.getState();
    if (
      latest.selectionGen !== myGen ||
      latest.mode !== myMode ||
      latest.ready !== 'ready' ||
      latest.phase === 'running'
    ) {
      return;
    }

    if (!inspected.ok) {
      rejectFileSelection(inspected.code, inspected.message, true, myGen);
      return;
    }

    if (!sm.selectFile(inspected.meta, myGen)) {
      return;
    }
    selectedFileObj = inspected.file;
  }

  els.pickFileBtn.addEventListener('click', () => {
    if (sm.getState().ready !== 'ready' || sm.getState().phase === 'running') return;
    els.fileInput.click();
  });

  els.fileInput.addEventListener('change', async () => {
    const s = sm.getState();
    if (s.ready !== 'ready' || s.phase === 'running') return;
    const check = fileIo.validateFileList(els.fileInput.files);
    if (check.cancelled) {
      // Picker cancelled: keep previous state untouched
      return;
    }
    if (!check.ok) {
      rejectFileSelection(check.code, check.message, false);
      return;
    }
    await handleChosenFile(check.file);
  });

  ['dragenter', 'dragover'].forEach((evName) => {
    els.dropZone.addEventListener(evName, (ev) => {
      ev.preventDefault();
      if (sm.getState().ready !== 'ready' || sm.getState().phase === 'running') return;
      els.dropZone.classList.add('is-dragover');
    });
  });

  ['dragleave', 'drop'].forEach((evName) => {
    els.dropZone.addEventListener(evName, (ev) => {
      ev.preventDefault();
      els.dropZone.classList.remove('is-dragover');
    });
  });

  els.dropZone.addEventListener('drop', async (ev) => {
    const s = sm.getState();
    if (s.ready !== 'ready' || s.phase === 'running') return;
    const check = fileIo.validateDroppedDataTransfer(ev.dataTransfer);
    if (!check.ok) {
      rejectFileSelection(check.code, check.message, false);
      return;
    }
    await handleChosenFile(check.file);
  });

  // --- Reject newline paste before browser strips it ---
  function handlePassphrasePaste(ev) {
    const pasted = ev.clipboardData ? ev.clipboardData.getData('text') : '';
    if (/[\r\n]/.test(pasted)) {
      ev.preventDefault();
      els.passphraseError.textContent = 'パスフレーズに改行は含められません。1行で入力してください';
      els.passphraseError.hidden = false;
      focusElement(els.passphraseError);
    }
  }

  els.passphraseInput.addEventListener('paste', handlePassphrasePaste);
  els.confirmInput.addEventListener('paste', handlePassphrasePaste);

  // Live warning check for periodic repetition (no strength meter)
  function updateLivePassphraseWarning() {
    if (sm.getState().mode !== 'encrypt') {
      els.passphraseWarning.hidden = true;
      return;
    }
    const p1 = els.passphraseInput.value;
    const p2 = els.confirmInput.value;
    if (p1.length >= 16 && p1 === p2) {
      const check = names.validatePassphraseForCreate(p1, p2);
      if (check.ok && check.warning) {
        els.passphraseWarning.textContent = '注意：' + check.warning;
        els.passphraseWarning.hidden = false;
        return;
      }
    }
    els.passphraseWarning.textContent = '';
    els.passphraseWarning.hidden = true;
  }

  els.passphraseInput.addEventListener('input', updateLivePassphraseWarning);
  els.confirmInput.addEventListener('input', updateLivePassphraseWarning);

  // --- Tab switching ---
  function handleTabSwitch(newMode) {
    if (sm.getState().phase === 'running') return;
    if (sm.getState().mode === newMode) return;
    terminateActiveWorker();
    clearSelectionAndPendingData();
    clearGeneratedPassword(false);
    sm.switchMode(newMode);
  }

  els.tabEncrypt.addEventListener('click', () => handleTabSwitch('encrypt'));
  els.tabDecrypt.addEventListener('click', () => handleTabSwitch('decrypt'));

  // --- Execution in dedicated Worker ---
  function startProcessing() {
    const s = sm.getState();
    if (s.ready !== 'ready' || s.phase !== 'selected' || !selectedFileObj) return;

    els.passphraseError.textContent = '';
    els.passphraseError.hidden = true;

    const p1Str = els.passphraseInput.value;
    const p2Str = els.confirmInput.value;

    let pass1Bytes = null;
    let pass2Bytes = null;

    if (s.mode === 'encrypt') {
      const v = names.validatePassphraseForCreate(p1Str, p2Str);
      if (!v.ok) {
        els.passphraseError.textContent = v.message;
        els.passphraseError.hidden = false;
        focusElement(els.passphraseError);
        return;
      }
      const enc1 = names.encodeStrictUtf8(p1Str);
      const enc2 = names.encodeStrictUtf8(p2Str);
      if (!enc1.ok || !enc2.ok) {
        els.passphraseError.textContent = 'パスフレーズに不正な文字が含まれています';
        els.passphraseError.hidden = false;
        focusElement(els.passphraseError);
        return;
      }
      pass1Bytes = enc1.bytes;
      pass2Bytes = enc2.bytes;
    } else {
      const v = names.validatePassphraseForDecrypt(p1Str);
      if (!v.ok) {
        els.passphraseError.textContent = v.message;
        els.passphraseError.hidden = false;
        focusElement(els.passphraseError);
        return;
      }
      const enc1 = names.encodeStrictUtf8(p1Str);
      if (!enc1.ok) {
        els.passphraseError.textContent = enc1.message;
        els.passphraseError.hidden = false;
        focusElement(els.passphraseError);
        return;
      }
      pass1Bytes = enc1.bytes;
    }

    // Clear generated password and UI passphrase fields immediately at handoff to Worker
    clearGeneratedPassword(false);
    clearPassphraseInputs();
    clearPendingOutput();

    const jobId = sm.startJob();
    if (jobId === null) {
      cryptoMod.zeroize(pass1Bytes);
      if (pass2Bytes) cryptoMod.zeroize(pass2Bytes);
      return;
    }

    const fileForJob = selectedFileObj;
    const expectedSize = fileForJob.size;
    const rawName = fileForJob.name;
    const mode = s.mode;

    let worker;
    try {
      worker = new Worker('./job.worker.js?v=' + encodeURIComponent(buildMeta.BUILD_ID));
    } catch (_) {
      cryptoMod.zeroize(pass1Bytes);
      if (pass2Bytes) cryptoMod.zeroize(pass2Bytes);
      clearFileInput();
      sm.failJob(jobId, 'WASM_FAILED', '暗号処理を準備できません。アプリを開き直してください');
      focusElement(els.errorPanel);
      return;
    }

    activeWorker = worker;

    worker.onmessage = (ev) => {
      const msg = ev && ev.data;
      if (!msg || msg.jobId !== jobId) return;

      if (msg.type === 'stage') {
        sm.updateStage(jobId, msg.stage);
        return;
      }

      // Terminate dedicated Worker immediately on final response
      terminateActiveWorker();

      if (msg.type === 'error') {
        clearFileInput();
        sm.failJob(jobId, msg.code, msg.message);
        focusElement(els.errorPanel);
        return;
      }

      if (msg.type === 'done' && msg.buffer instanceof ArrayBuffer) {
        const bytes = new Uint8Array(msg.buffer);
        const accepted = sm.completeJob(jobId, msg.mode, {
          candidateName: msg.candidateName,
          byteLength: msg.byteLength,
          nameChanged: msg.nameChanged,
          nameChangeReasons: msg.nameChangeReasons,
          duplicateExample: msg.duplicateExample,
          sizeTier: msg.sizeTier,
        });
        if (!accepted) {
          // Stale or cancelled job: zeroize immediately and discard
          cryptoMod.zeroize(bytes);
          return;
        }
        clearFileInput();
        pendingOutputBytes = bytes;
        pendingOutputJobId = jobId;
        pendingOutputMode = msg.mode;
        focusElement(els.saveHeading);
      }
    };

    worker.onerror = async () => {
      terminateActiveWorker();
      clearFileInput();
      sm.failJob(jobId, 'UNKNOWN_ERROR', '処理を完了できません。開き直してください');
      focusElement(els.errorPanel);
      // Detect cache eviction or integrity mismatch and return to standby screen for same-build re-preparation (DESIGN.md 1.2)
      if (navigator.serviceWorker && navigator.serviceWorker.controller) {
        const swStatus = await querySwStatus(navigator.serviceWorker.controller);
        const parsed = parseSwReadinessStatus(swStatus);
        if (!parsed.isComplete) {
          applySwReadinessCounts(parsed);
          sm.setReady(
            'not_ready',
            !parsed.validBuild
              ? '画面とキャッシュの版が一致していません。すべてのタブを閉じて開き直すか、再試行してください'
              : '準備が終わっていません。通信できる場所で再試行してください'
          );
          els.readinessRetry.hidden = false;
        }
      }
    };

    try {
      if (mode === 'encrypt') {
        const buf1 = pass1Bytes.buffer;
        const buf2 = pass2Bytes.buffer;
        worker.postMessage(
          {
            type: 'encrypt',
            jobId,
            file: fileForJob,
            rawName,
            expectedSize,
            passphrase1Buffer: buf1,
            passphrase2Buffer: buf2,
          },
          [buf1, buf2]
        );
      } else {
        const buf1 = pass1Bytes.buffer;
        worker.postMessage(
          {
            type: 'decrypt',
            jobId,
            file: fileForJob,
            expectedSize,
            passphraseBuffer: buf1,
          },
          [buf1]
        );
      }
    } catch (_) {
      // Handoff failure (m3): terminate Worker, wipe input bytes, release File ref, transition to error
      terminateActiveWorker();
      try {
        cryptoMod.zeroize(pass1Bytes);
      } catch (_) {}
      if (pass2Bytes) {
        try {
          cryptoMod.zeroize(pass2Bytes);
        } catch (_) {}
      }
      clearFileInput();
      sm.failJob(jobId, 'UNKNOWN_ERROR', '処理を完了できません。開き直してください');
      focusElement(els.errorPanel);
    }
  }

  els.runBtn.addEventListener('click', startProcessing);

  els.cancelBtn.addEventListener('click', () => {
    terminateActiveWorker();
    clearSelectionAndPendingData();
    sm.cancelJob('中断しました。保存していません。再選択してください');
    focusElement(els.errorPanel);
  });

  // --- Save & Discard (strictly gated through state machine) ---
  els.downloadBtn.addEventListener('click', () => {
    const s = sm.getState();
    if (!s.saveMeta || !pendingOutputBytes) return;
    const jobId = s.saveMeta.jobId;
    const mode = s.saveMeta.mode;
    const candidateName = s.saveMeta.candidateName;

    // Cross-check state & pending output correspondence before opening download
    if (
      pendingOutputJobId !== jobId ||
      pendingOutputMode !== mode ||
      !sm.canSave(jobId, mode)
    ) {
      clearPendingOutput();
      return;
    }

    // Lock button immediately against double-click
    els.downloadBtn.disabled = true;
    els.discardBtn.disabled = true;

    const bytesToDeliver = pendingOutputBytes;
    isHandingOff = true;
    const res = downloader.deliver(bytesToDeliver, candidateName);
    // Clear UI output reference immediately after handoff
    pendingOutputBytes = null;
    pendingOutputJobId = null;
    pendingOutputMode = null;
    cryptoMod.zeroize(bytesToDeliver);
    setTimeout(() => {
      isHandingOff = false;
    }, 0);

    if (!res.ok) {
      if (res.stage === 'before_start') {
        sm.failHandoffBeforeStart('保存を開始できません。保存していません。やり直してください');
      } else {
        sm.markHandoffUncertain('保存結果を確認できません。空き容量とダウンロード一覧を確認してください');
      }
      focusElement(els.errorPanel);
      return;
    }

    sm.beginHandoff(jobId, mode);
    focusElement(els.handoffPanel);
  });

  els.discardBtn.addEventListener('click', () => {
    clearSelectionAndPendingData();
    sm.discardSave();
  });

  // --- Password generator UI (DESIGN-AMENDMENT-1) ---
  function readGeneratorOptions() {
    const raw = els.genLength.value.trim();
    const parsed = /^[0-9]+$/.test(raw) ? Number(raw) : NaN;
    return {
      length: parsed,
      upper: els.genUpper.checked,
      lower: els.genLower.checked,
      digits: els.genDigits.checked,
      symbols: els.genSymbols.checked,
      excludeAmbiguous: els.genExcludeAmbiguous.checked,
      leading4Digits: els.genLeading4Digits.checked,
    };
  }

  function handleGeneratorOptionChange() {
    // Discard previous generated result on any option change (Amendment §5)
    clearGeneratedPassword(false);
    els.genError.textContent = '';
    els.genError.hidden = true;
    const check = passwordGen.validateOptions(readGeneratorOptions());
    if (check.ok && check.warning) {
      els.genWarning.textContent = '注意：' + check.warning;
      els.genWarning.hidden = false;
    } else {
      els.genWarning.textContent = '';
      els.genWarning.hidden = true;
    }
  }

  [
    els.genLength,
    els.genUpper,
    els.genLower,
    els.genDigits,
    els.genSymbols,
    els.genExcludeAmbiguous,
    els.genLeading4Digits,
  ].forEach((el) => {
    el.addEventListener('input', handleGeneratorOptionChange);
    el.addEventListener('change', handleGeneratorOptionChange);
  });

  els.genRunBtn.addEventListener('click', () => {
    if (sm.getState().phase === 'running') return;
    clearGeneratedPassword(false);
    els.genError.textContent = '';
    els.genError.hidden = true;
    els.genWarning.textContent = '';
    els.genWarning.hidden = true;

    const result = passwordGen.generatePassword(readGeneratorOptions());
    if (!result.ok) {
      els.genError.textContent = result.message;
      els.genError.hidden = false;
      focusElement(els.genError);
      return;
    }

    generatedPassword = result.password;
    els.genOutput.textContent = generatedPassword;
    els.genOutputWrap.hidden = false;
    els.genCopyBtn.disabled = false;
    els.genInsertBtn.disabled = sm.getState().mode !== 'encrypt';
    if (result.warning) {
      els.genWarning.textContent = '注意：' + result.warning;
      els.genWarning.hidden = false;
    }
  });

  els.genCopyBtn.addEventListener('click', async () => {
    if (!generatedPassword) return;
    els.genFeedback.hidden = false;
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
        throw new Error('Clipboard API unavailable');
      }
      await navigator.clipboard.writeText(generatedPassword);
      els.genFeedback.textContent =
        'コピーしました。保管先へ貼り付けたら、クリップボードにご注意ください';
      els.genFeedback.className = 'feedback-msg is-ok';
    } catch (_) {
      // Keep result visible for manual copy (Amendment §4)
      els.genFeedback.textContent =
        'コピーできません。クリップボードの利用許可を確認してください（上の結果を手動で選択してコピーできます）';
      els.genFeedback.className = 'feedback-msg is-error';
    }
  });

  els.genInsertBtn.addEventListener('click', () => {
    const s = sm.getState();
    if (!generatedPassword || s.mode !== 'encrypt') return;
    const check = passwordGen.canInsertIntoPassphrase(generatedPassword);
    if (!check.ok) {
      els.genFeedback.textContent = check.message;
      els.genFeedback.className = 'feedback-msg is-error';
      els.genFeedback.hidden = false;
      focusElement(els.genFeedback);
      return;
    }
    if (s.phase !== 'selected') {
      els.genFeedback.textContent = '先に暗号化するファイルを選んでから押してください';
      els.genFeedback.className = 'feedback-msg is-error';
      els.genFeedback.hidden = false;
      focusElement(els.genFeedback);
      return;
    }
    els.passphraseInput.value = generatedPassword;
    els.confirmInput.value = generatedPassword;
    updateLivePassphraseWarning();
    els.genFeedback.textContent =
      '暗号化のパスフレーズ欄（入力・確認）に入れました。内容を確認して実行してください';
    els.genFeedback.className = 'feedback-msg is-ok';
    els.genFeedback.hidden = false;
  });

  // --- Info & Public URL ---
  function initInfoSection() {
    els.infoVersion.textContent = `Made by YUU ／ v${buildMeta.APP_VERSION}`;
    if (buildMeta.PUBLIC_URL) {
      els.publicUrlInput.value = buildMeta.PUBLIC_URL;
      els.publicUrlInput.disabled = false;
      els.publicUrlCopyBtn.disabled = false;
    } else {
      els.publicUrlInput.value = '公開後に設定';
      els.publicUrlInput.disabled = true;
      els.publicUrlCopyBtn.disabled = true;
    }
  }

  els.publicUrlCopyBtn.addEventListener('click', async () => {
    if (!buildMeta.PUBLIC_URL) return;
    els.publicUrlFeedback.hidden = false;
    try {
      await navigator.clipboard.writeText(buildMeta.PUBLIC_URL);
      els.publicUrlFeedback.textContent = '公開URLをコピーしました';
    } catch (_) {
      els.publicUrlFeedback.textContent = 'コピーできません。上のURLを手動で選択してコピーしてください';
    }
  });

  // --- Lifecycle events (visibilitychange, pagehide, bfcache) ---
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      wipeAllTransientForBackground();
    }
  });

  window.addEventListener('pagehide', () => {
    downloader.revokeNow();
    wipeAllTransientForBackground();
  });

  window.addEventListener('pageshow', (ev) => {
    if (ev.persisted) {
      wipeAllTransientForBackground();
    }
  });

  els.themeToggle.addEventListener('click', toggleTheme);
  els.readinessRetry.addEventListener('click', () => initializeReadiness(true));

  // Boot
  loadInitialTheme();
  initInfoSection();
  render(sm.getState());
  initializeReadiness(false);
})();
