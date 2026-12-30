(function (root, factory) {
  let limits;
  let names;
  let format;
  let cryptoMod;
  if (typeof module !== 'undefined' && module.exports) {
    limits = require('./limits.js');
    names = require('./names.js');
    format = require('./format.js');
    cryptoMod = require('./crypto.js');
  } else {
    limits = root.SealApp && root.SealApp.limits;
    names = root.SealApp && root.SealApp.names;
    format = root.SealApp && root.SealApp.format;
    cryptoMod = root.SealApp && root.SealApp.crypto;
  }
  const api = factory(limits, names, format, cryptoMod);
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.verify = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function (limits, names, format, cryptoMod) {
  'use strict';

  function compareByteArrays(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
    if (a.byteLength !== b.byteLength) return false;
    for (let i = 0; i < a.byteLength; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  // Shared verifier used by BOTH normal decryption AND trial-decrypt self-verification.
  // Has NO download/save capability.
  async function verifyAndDecryptSeal(opts) {
    const { sealBytes, passphraseUtf8, argon2idFn, subtle, onStage } = opts;

    let aesKey = null;
    try {
      if (onStage) onStage('format');
      const env = format.parseSealEnvelope(sealBytes);
      if (!env.ok) {
        return {
          ok: false,
          phase: 'format',
          code: env.code,
          message: env.message,
        };
      }

      if (onStage) onStage('kdf');
      let rawKey;
      try {
        rawKey = await cryptoMod.deriveRawKey(passphraseUtf8, env.salt, argon2idFn);
      } finally {
        cryptoMod.zeroize(passphraseUtf8);
      }
      aesKey = await cryptoMod.importAesGcmKey(rawKey, 'decrypt', subtle);

      if (onStage) onStage('decrypt');
      let plaintextBytes;
      try {
        plaintextBytes = await cryptoMod.aesGcmDecrypt(
          aesKey,
          env.nonce,
          env.aad,
          env.ciphertextAndTag,
          subtle
        );
      } catch (_) {
        return {
          ok: false,
          phase: 'auth',
          code: 'AUTH_FAILED',
          message: 'パスフレーズが違うか、ファイルが破損・変更されています。入力を確認し、別の世代も試してください',
        };
      } finally {
        aesKey = null;
      }

      if (onStage) onStage('inner');
      const parsed = format.parsePlaintext(plaintextBytes);
      if (!parsed.ok) {
        cryptoMod.zeroize(plaintextBytes);
        return {
          ok: false,
          phase: 'inner',
          code: parsed.code,
          message: parsed.message,
        };
      }

      return {
        ok: true,
        plaintextBytes,
        nameBytes: parsed.nameBytes,
        nameString: parsed.nameString,
        bodyBytes: parsed.bodyBytes,
      };
    } catch (e) {
      cryptoMod.zeroize(passphraseUtf8);
      if (e && e.code) {
        return {
          ok: false,
          phase: e.code === 'EMPTY_PASSPHRASE' ? 'input' : 'kdf',
          code: e.code,
          message: e.message,
        };
      }
      throw e;
    } finally {
      aesKey = null;
      cryptoMod.zeroize(passphraseUtf8);
    }
  }

  function formatVerifyFailureMessage(phase) {
    const phaseLabel =
      phase === 'format'
        ? '外形検査'
        : phase === 'auth'
          ? '認証・復号'
          : phase === 'inner'
            ? '内部形式検査'
            : phase === 'kdf'
              ? '鍵の再作成'
              : '検証';
    return `保存前の検証（${phaseLabel}）で、作成したファイルを開けませんでした。原本を残してやり直してください`;
  }

  // Encrypt + independent trial-decrypt self-verification (DESIGN.md Chapter 4.1)
  async function encryptAndSelfVerify(opts) {
    const {
      rawNameString,
      originalBodyBytes,
      passphrase1Utf8,
      passphrase2Utf8,
      argon2idFn,
      subtle,
      getRandomBytesFn,
      onStage,
      fixedSalt,
      fixedNonce,
      tamperSealHook, // undefined in production; only for automated fault-injection tests
    } = opts;

    const rng = getRandomBytesFn || cryptoMod.getRandomBytes;
    let originalNameBytes = null;
    let ownedSealBytes = null;

    try {
      const nameCheck = names.validateInputFileName(rawNameString);
      if (!nameCheck.ok) {
        return { ok: false, code: nameCheck.code, message: nameCheck.message };
      }
      originalNameBytes = nameCheck.utf8Bytes;
      const sizeCheck = limits.classifyEncryptSize(originalBodyBytes.byteLength);
      if (!sizeCheck.ok) {
        return { ok: false, code: sizeCheck.code, message: sizeCheck.message };
      }
      if (!compareByteArrays(passphrase1Utf8, passphrase2Utf8)) {
        return {
          ok: false,
          code: 'CONFIRM_MISMATCH',
          message: '確認用のパスフレーズが一致しません',
        };
      }

      // Acquire salt (16 B) and nonce (12 B) separately via Web Crypto
      let salt16 = null;
      let nonce12 = null;
      try {
        salt16 = fixedSalt ? new Uint8Array(fixedSalt) : rng(format.ARGON2_SALT_LEN);
        nonce12 = fixedNonce ? new Uint8Array(fixedNonce) : rng(limits.NONCE_SIZE);
      } catch (e) {
        if (salt16) cryptoMod.zeroize(salt16);
        if (nonce12) cryptoMod.zeroize(nonce12);
        return {
          ok: false,
          code: 'RANDOM_FAILED',
          message: '安全な乱数を取得できません',
        };
      }

      // Keep originalNameBytes and originalBodyBytes immutable as comparison baseline
      let sealBytes;
      try {
        const sealed = await cryptoMod.sealWithParams({
          nameUtf8: originalNameBytes,
          bodyBytes: originalBodyBytes,
          passphraseUtf8: passphrase1Utf8,
          salt16,
          nonce12,
          argon2idFn,
          subtle,
          onStage: (st) => {
            if (onStage) onStage(st);
          },
        });
        sealBytes = sealed.sealBytes;
        ownedSealBytes = sealBytes;
      } catch (e) {
        if (e && e.code) {
          return { ok: false, code: e.code, message: e.message };
        }
        throw e;
      } finally {
        cryptoMod.zeroize(salt16);
        cryptoMod.zeroize(nonce12);
      }

      if (typeof tamperSealHook === 'function') {
        tamperSealHook(sealBytes);
      }

      // Pass ONLY the finished sealBytes and passphrase2Utf8 to the shared verifier
      const verifyRes = await verifyAndDecryptSeal({
        sealBytes,
        passphraseUtf8: passphrase2Utf8,
        argon2idFn,
        subtle,
        onStage: (st) => {
          if (!onStage) return;
          if (st === 'kdf') onStage('verify-kdf');
          else if (st === 'decrypt') onStage('verify-decrypt');
          else if (st === 'inner') onStage('verify-compare');
        },
      });

      if (!verifyRes.ok) {
        cryptoMod.zeroize(sealBytes);
        ownedSealBytes = null;
        if (verifyRes.code === 'OUT_OF_MEMORY' || verifyRes.code === 'WASM_FAILED') {
          return { ok: false, code: verifyRes.code, message: verifyRes.message };
        }
        return {
          ok: false,
          code: 'VERIFY_FAILED',
          verifyPhase: verifyRes.phase,
          message: formatVerifyFailureMessage(verifyRes.phase),
        };
      }

      if (onStage) onStage('verify-compare');
      let nameMatches = false;
      let bodyMatches = false;
      try {
        // Direct subarray comparison with zero copy
        nameMatches = compareByteArrays(verifyRes.nameBytes, originalNameBytes);
        bodyMatches = compareByteArrays(verifyRes.bodyBytes, originalBodyBytes);
      } finally {
        cryptoMod.zeroize(verifyRes.plaintextBytes);
      }

      if (!nameMatches || !bodyMatches) {
        cryptoMod.zeroize(sealBytes);
        ownedSealBytes = null;
        return {
          ok: false,
          code: 'VERIFY_MISMATCH',
          verifyPhase: 'compare',
          message:
            '保存前の検証で、元の名前または内容と一致しません。原本を残してやり直してください',
        };
      }

      // Transfer ownership of the EXACT verified continuous buffer (never reconstructed)
      ownedSealBytes = null;
      return {
        ok: true,
        sealBytes,
      };
    } finally {
      cryptoMod.zeroize(passphrase1Utf8);
      cryptoMod.zeroize(passphrase2Utf8);
      if (originalNameBytes) cryptoMod.zeroize(originalNameBytes);
      if (ownedSealBytes) cryptoMod.zeroize(ownedSealBytes);
    }
  }

  // Normal decryption for export: returns ONLY the isolated body bytes + sanitized candidate name
  async function decryptForExport(opts) {
    const { sealBytes, passphraseUtf8, argon2idFn, subtle, onStage } = opts;

    const res = await verifyAndDecryptSeal({
      sealBytes,
      passphraseUtf8,
      argon2idFn,
      subtle,
      onStage,
    });

    if (!res.ok) {
      return res;
    }

    let ownedBodyCopy = null;
    try {
      const sizeCheck = limits.classifyDecryptedBodySize(res.bodyBytes.byteLength);
      if (!sizeCheck.ok) {
        return {
          ok: false,
          phase: 'inner',
          code: 'INVALID_INNER_FORMAT',
          message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
        };
      }

      // Copy ONLY the authenticated body slice into an independent buffer so filename/prefix bytes are never exported
      const bodyCopy = new Uint8Array(res.bodyBytes.byteLength);
      bodyCopy.set(res.bodyBytes);
      ownedBodyCopy = bodyCopy;

      const nameInfo = names.sanitizeRestoreFileName(res.nameString);
      ownedBodyCopy = null;
      return {
        ok: true,
        bodyBytes: bodyCopy,
        candidateName: nameInfo.candidateName,
        nameChanged: nameInfo.changed,
        nameChangeReasons: nameInfo.reasons,
        duplicateExample: nameInfo.duplicateExample,
        sizeTier: sizeCheck.tier,
        sizeWarning: sizeCheck.tier === 'warn' ? sizeCheck.message : null,
      };
    } finally {
      // Always zero the full plaintext buffer (which contained name length + raw name + body)
      cryptoMod.zeroize(res.plaintextBytes);
      if (ownedBodyCopy) {
        cryptoMod.zeroize(ownedBodyCopy);
      }
    }
  }

  return Object.freeze({
    compareByteArrays,
    verifyAndDecryptSeal,
    encryptAndSelfVerify,
    decryptForExport,
  });
});
