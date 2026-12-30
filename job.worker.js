'use strict';

(function () {
  const query = typeof self !== 'undefined' && self.location ? self.location.search : '';
  const suffix = query || '';

  let loadError = null;
  try {
    importScripts(
      './vendor/hash-wasm-argon2.umd.min.js' + suffix,
      './limits.js' + suffix,
      './names.js' + suffix,
      './format.js' + suffix,
      './crypto.js' + suffix,
      './verify.js' + suffix
    );
  } catch (e) {
    loadError = e;
  }

  function classifyUnexpectedError(err) {
    if (err && err.code && typeof err.message === 'string') {
      return { code: err.code, message: err.message };
    }
    if (
      err instanceof RangeError ||
      (typeof WebAssembly !== 'undefined' && err instanceof WebAssembly.RuntimeError)
    ) {
      return {
        code: 'OUT_OF_MEMORY',
        message: 'メモリが足りません。他のアプリを閉じてください',
      };
    }
    const msg = err && typeof err.message === 'string' ? err.message : '';
    if (/memory|alloc|out of memory/i.test(msg)) {
      return {
        code: 'OUT_OF_MEMORY',
        message: 'メモリが足りません。他のアプリを閉じてください',
      };
    }
    return {
      code: 'UNKNOWN_ERROR',
      message: '処理を完了できません。開き直してください',
    };
  }

  function getArgon2idFn() {
    if (loadError || !self.hashwasm || typeof self.hashwasm.argon2id !== 'function') {
      return null;
    }
    return self.hashwasm.argon2id;
  }

  async function handlePingWasm(msg) {
    const argon2idFn = getArgon2idFn();
    if (!argon2idFn || typeof WebAssembly === 'undefined' || !self.crypto || !self.crypto.subtle) {
      self.postMessage({
        type: 'pong-wasm',
        ok: false,
        code: 'WASM_FAILED',
        message: '暗号処理を準備できません。アプリを開き直してください',
      });
      return;
    }
    try {
      // Minimal 8 KiB, 1-pass check to confirm WASM compiles and runs under current CSP
      const probePass = new Uint8Array([0x70]);
      const probeSalt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
      const out = await argon2idFn({
        password: probePass,
        salt: probeSalt,
        parallelism: 1,
        iterations: 1,
        memorySize: 8,
        hashLength: 4,
        outputType: 'binary',
      });
      probePass.fill(0);
      probeSalt.fill(0);
      const ok = out instanceof Uint8Array && out.byteLength === 4;
      if (out instanceof Uint8Array) out.fill(0);
      self.postMessage({
        type: 'pong-wasm',
        ok,
        code: ok ? 'OK' : 'WASM_FAILED',
        message: ok ? '' : '暗号処理を準備できません。アプリを開き直してください',
      });
    } catch (_) {
      self.postMessage({
        type: 'pong-wasm',
        ok: false,
        code: 'WASM_FAILED',
        message: '暗号処理を準備できません。アプリを開き直してください',
      });
    }
  }

  async function readFileStrict(file, expectedSize) {
    let ab;
    try {
      ab = await file.arrayBuffer();
    } catch (_) {
      const err = new Error('ファイルを読み取れません。選び直してください');
      err.code = 'READ_FAILED';
      throw err;
    }
    const bytes = new Uint8Array(ab);
    if (typeof expectedSize === 'number' && bytes.byteLength !== expectedSize) {
      // Wipe owned read buffer before throwing on size mismatch (m3)
      bytes.fill(0);
      const err = new Error('選択時とファイルサイズが変わっています。選び直してください');
      err.code = 'READ_FAILED';
      throw err;
    }
    return bytes;
  }

  async function handleEncrypt(msg) {
    const { jobId, file, rawName, expectedSize, passphrase1Buffer, passphrase2Buffer } = msg;
    const cryptoMod = self.SealApp && self.SealApp.crypto;
    const verifyMod = self.SealApp && self.SealApp.verify;
    const argon2idFn = getArgon2idFn();

    const p1 = passphrase1Buffer ? new Uint8Array(passphrase1Buffer) : new Uint8Array(0);
    const p2 = passphrase2Buffer ? new Uint8Array(passphrase2Buffer) : new Uint8Array(0);
    let bodyBytes = null;
    let ownedOutputBytes = null;

    try {
      if (!cryptoMod || !verifyMod || !argon2idFn) {
        self.postMessage({
          type: 'error',
          jobId,
          mode: 'encrypt',
          code: 'WASM_FAILED',
          message: '暗号処理を準備できません。アプリを開き直してください',
        });
        return;
      }

      self.postMessage({ type: 'stage', jobId, mode: 'encrypt', stage: 'reading' });
      bodyBytes = await readFileStrict(file, expectedSize);

      const res = await verifyMod.encryptAndSelfVerify({
        rawNameString: rawName,
        originalBodyBytes: bodyBytes,
        passphrase1Utf8: p1,
        passphrase2Utf8: p2,
        argon2idFn,
        subtle: self.crypto.subtle,
        getRandomBytesFn: cryptoMod.getRandomBytes,
        onStage: (stage) => {
          self.postMessage({ type: 'stage', jobId, mode: 'encrypt', stage });
        },
      });

      if (!res.ok) {
        self.postMessage({
          type: 'error',
          jobId,
          mode: 'encrypt',
          code: res.code,
          verifyPhase: res.verifyPhase || null,
          message: res.message,
        });
        return;
      }

      ownedOutputBytes = res.sealBytes;

      // Generate seal filename using Web Crypto 4 random bytes and local time
      let rand4;
      try {
        rand4 = cryptoMod.getRandomBytes(4);
      } catch (_) {
        cryptoMod.zeroize(ownedOutputBytes);
        ownedOutputBytes = null;
        self.postMessage({
          type: 'error',
          jobId,
          mode: 'encrypt',
          code: 'RANDOM_FAILED',
          message: '安全な乱数を取得できません',
        });
        return;
      }

      const candidateName = self.SealApp.names.formatSealFileName(new Date(), rand4);
      cryptoMod.zeroize(rand4);

      const outBuffer = res.sealBytes.buffer;
      const outLength = res.sealBytes.byteLength;
      self.postMessage(
        {
          type: 'done',
          jobId,
          mode: 'encrypt',
          buffer: outBuffer,
          byteLength: outLength,
          candidateName,
          nameChanged: false,
          nameChangeReasons: [],
          duplicateExample: self.SealApp.names.makeDuplicateExample(candidateName),
          sizeTier: 'ok',
        },
        [outBuffer]
      );
      ownedOutputBytes = null;
    } catch (err) {
      const classified = classifyUnexpectedError(err);
      self.postMessage({
        type: 'error',
        jobId,
        mode: 'encrypt',
        code: classified.code,
        message: classified.message,
      });
    } finally {
      p1.fill(0);
      p2.fill(0);
      if (bodyBytes) {
        bodyBytes.fill(0);
        bodyBytes = null;
      }
      if (ownedOutputBytes) {
        try {
          ownedOutputBytes.fill(0);
        } catch (_) {}
        ownedOutputBytes = null;
      }
    }
  }

  async function handleDecrypt(msg) {
    const { jobId, file, expectedSize, passphraseBuffer } = msg;
    const cryptoMod = self.SealApp && self.SealApp.crypto;
    const verifyMod = self.SealApp && self.SealApp.verify;
    const argon2idFn = getArgon2idFn();

    const pass = passphraseBuffer ? new Uint8Array(passphraseBuffer) : new Uint8Array(0);
    let sealBytes = null;
    let ownedOutputBytes = null;

    try {
      if (!cryptoMod || !verifyMod || !argon2idFn) {
        self.postMessage({
          type: 'error',
          jobId,
          mode: 'decrypt',
          code: 'WASM_FAILED',
          message: '暗号処理を準備できません。アプリを開き直してください',
        });
        return;
      }

      self.postMessage({ type: 'stage', jobId, mode: 'decrypt', stage: 'reading' });
      sealBytes = await readFileStrict(file, expectedSize);

      const res = await verifyMod.decryptForExport({
        sealBytes,
        passphraseUtf8: pass,
        argon2idFn,
        subtle: self.crypto.subtle,
        onStage: (stage) => {
          self.postMessage({ type: 'stage', jobId, mode: 'decrypt', stage });
        },
      });

      if (!res.ok) {
        self.postMessage({
          type: 'error',
          jobId,
          mode: 'decrypt',
          code: res.code,
          message: res.message,
        });
        return;
      }

      ownedOutputBytes = res.bodyBytes;
      const outBuffer = res.bodyBytes.buffer;
      const outLength = res.bodyBytes.byteLength;
      self.postMessage(
        {
          type: 'done',
          jobId,
          mode: 'decrypt',
          buffer: outBuffer,
          byteLength: outLength,
          candidateName: res.candidateName,
          nameChanged: res.nameChanged,
          nameChangeReasons: res.nameChangeReasons,
          duplicateExample: res.duplicateExample,
          sizeTier: res.sizeTier,
        },
        [outBuffer]
      );
      ownedOutputBytes = null;
    } catch (err) {
      const classified = classifyUnexpectedError(err);
      self.postMessage({
        type: 'error',
        jobId,
        mode: 'decrypt',
        code: classified.code,
        message: classified.message,
      });
    } finally {
      pass.fill(0);
      if (sealBytes) {
        sealBytes.fill(0);
        sealBytes = null;
      }
      if (ownedOutputBytes) {
        try {
          ownedOutputBytes.fill(0);
        } catch (_) {}
        ownedOutputBytes = null;
      }
    }
  }

  self.onmessage = function (ev) {
    const msg = ev && ev.data;
    if (!msg || typeof msg.type !== 'string') return;
    if (msg.type === 'ping-wasm') {
      handlePingWasm(msg);
    } else if (msg.type === 'encrypt') {
      handleEncrypt(msg);
    } else if (msg.type === 'decrypt') {
      handleDecrypt(msg);
    }
  };
})();
