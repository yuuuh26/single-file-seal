(function (root, factory) {
  let format;
  if (typeof module !== 'undefined' && module.exports) {
    format = require('./format.js');
  } else {
    format = root.SealApp && root.SealApp.format;
  }
  const api = factory(format);
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.crypto = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function (format) {
  'use strict';

  function zeroize(arr) {
    if (arr && typeof arr.fill === 'function') {
      arr.fill(0);
    }
  }

  function makeTypedError(code, message, cause) {
    const err = new Error(message);
    err.code = code;
    if (cause !== undefined) {
      err.cause = cause;
    }
    return err;
  }

  function getRandomBytes(length) {
    if (!Number.isSafeInteger(length) || length < 1) {
      throw makeTypedError('RANDOM_FAILED', '安全な乱数を取得できません');
    }
    const cryptoObj = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
      throw makeTypedError('RANDOM_FAILED', '安全な乱数を取得できません');
    }
    const out = new Uint8Array(length);
    try {
      cryptoObj.getRandomValues(out);
    } catch (e) {
      zeroize(out);
      throw makeTypedError('RANDOM_FAILED', '安全な乱数を取得できません', e);
    }
    return out;
  }

  function getSubtle(subtleOverride) {
    const subtle =
      subtleOverride ||
      (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle);
    if (!subtle || typeof subtle.importKey !== 'function') {
      throw makeTypedError('WASM_FAILED', '暗号処理を準備できません。アプリを開き直してください');
    }
    return subtle;
  }

  async function deriveRawKey(passphraseUtf8, salt16, argon2idFn) {
    if (!(passphraseUtf8 instanceof Uint8Array)) {
      throw makeTypedError('INVALID_INPUT', 'パスフレーズの形式が不正です');
    }
    if (passphraseUtf8.byteLength === 0) {
      throw makeTypedError('EMPTY_PASSPHRASE', 'パスフレーズを入力してください');
    }
    if (!(salt16 instanceof Uint8Array) || salt16.byteLength !== format.ARGON2_SALT_LEN) {
      throw makeTypedError('INVALID_SALT', 'saltの形式が不正です');
    }
    if (typeof argon2idFn !== 'function') {
      throw makeTypedError('WASM_FAILED', '暗号処理を準備できません。アプリを開き直してください');
    }

    let derived;
    try {
      derived = await argon2idFn({
        password: passphraseUtf8,
        salt: salt16,
        parallelism: format.ARGON2_PARALLELISM,
        iterations: format.ARGON2_ITERATIONS,
        memorySize: format.ARGON2_MEMORY_KIB,
        hashLength: 32,
        outputType: 'binary',
      });
    } catch (e) {
      if (e instanceof RangeError || (typeof WebAssembly !== 'undefined' && e instanceof WebAssembly.RuntimeError)) {
        throw makeTypedError('OUT_OF_MEMORY', 'メモリが足りません。他のアプリを閉じてください', e);
      }
      const msg = e && typeof e.message === 'string' ? e.message : '';
      if (/memory|alloc|out of memory/i.test(msg)) {
        throw makeTypedError('OUT_OF_MEMORY', 'メモリが足りません。他のアプリを閉じてください', e);
      }
      throw makeTypedError('WASM_FAILED', '暗号処理を準備できません。アプリを開き直してください', e);
    }

    if (!(derived instanceof Uint8Array) || derived.byteLength !== 32) {
      if (derived instanceof Uint8Array) {
        zeroize(derived);
      } else if (ArrayBuffer.isView(derived)) {
        zeroize(new Uint8Array(derived.buffer, derived.byteOffset, derived.byteLength));
      } else if (derived instanceof ArrayBuffer) {
        zeroize(new Uint8Array(derived));
      }
      throw makeTypedError('WASM_FAILED', '暗号処理を準備できません。アプリを開き直してください');
    }
    return derived;
  }

  async function importAesGcmKey(rawKey32, usage, subtleOverride) {
    if (!(rawKey32 instanceof Uint8Array) || rawKey32.byteLength !== 32) {
      if (rawKey32 instanceof Uint8Array) {
        zeroize(rawKey32);
      } else if (ArrayBuffer.isView(rawKey32)) {
        zeroize(new Uint8Array(rawKey32.buffer, rawKey32.byteOffset, rawKey32.byteLength));
      }
      throw makeTypedError('INVALID_KEY', '鍵の長さが不正です');
    }
    if (usage !== 'encrypt' && usage !== 'decrypt') {
      zeroize(rawKey32);
      throw makeTypedError('INVALID_USAGE', '鍵用途が不正です');
    }
    const subtle = getSubtle(subtleOverride);
    try {
      // Non-extractable and single-purpose ('encrypt' or 'decrypt')
      return await subtle.importKey(
        'raw',
        rawKey32,
        { name: 'AES-GCM', length: 256 },
        false,
        [usage]
      );
    } finally {
      zeroize(rawKey32);
    }
  }

  async function aesGcmEncrypt(cryptoKey, nonce12, aad58, plaintext, subtleOverride) {
    const subtle = getSubtle(subtleOverride);
    const buf = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce12,
        additionalData: aad58,
        tagLength: 128,
      },
      cryptoKey,
      plaintext
    );
    return new Uint8Array(buf);
  }

  async function aesGcmDecrypt(cryptoKey, nonce12, aad58, ciphertextAndTag, subtleOverride) {
    const subtle = getSubtle(subtleOverride);
    const buf = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce12,
        additionalData: aad58,
        tagLength: 128,
      },
      cryptoKey,
      ciphertextAndTag
    );
    return new Uint8Array(buf);
  }

  async function sealWithParams(opts) {
    const {
      nameUtf8,
      bodyBytes,
      passphraseUtf8,
      salt16,
      nonce12,
      argon2idFn,
      subtle,
      onStage,
    } = opts;

    const plaintext = format.buildPlaintext(nameUtf8, bodyBytes);
    const prefix42 = format.buildPrefix(salt16, plaintext.byteLength);
    const aad58 = format.buildAad(prefix42);

    let aesKey = null;
    let ciphertextAndTag = null;
    try {
      if (onStage) onStage('kdf');
      const rawKey = await deriveRawKey(passphraseUtf8, salt16, argon2idFn);
      // Immediately clear input passphrase bytes once KDF finishes
      zeroize(passphraseUtf8);
      // importAesGcmKey zeroes rawKey in finally
      aesKey = await importAesGcmKey(rawKey, 'encrypt', subtle);

      if (onStage) onStage('encrypt');
      ciphertextAndTag = await aesGcmEncrypt(aesKey, nonce12, aad58, plaintext, subtle);
      aesKey = null;
      zeroize(plaintext);

      const sealBytes = format.assembleSeal(prefix42, nonce12, ciphertextAndTag);
      return {
        sealBytes,
        prefix42,
        aad58,
      };
    } finally {
      aesKey = null;
      zeroize(passphraseUtf8);
      zeroize(plaintext);
      if (ciphertextAndTag) zeroize(ciphertextAndTag);
    }
  }

  return Object.freeze({
    zeroize,
    makeTypedError,
    getRandomBytes,
    deriveRawKey,
    importAesGcmKey,
    aesGcmEncrypt,
    aesGcmDecrypt,
    sealWithParams,
  });
});
