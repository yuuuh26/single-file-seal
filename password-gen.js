(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.passwordGen = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const LOWER = 'abcdefghijklmnopqrstuvwxyz';
  const DIGITS = '0123456789';
  // ASCII 33..47, 58..64, 91..96, 123..126 (all 32 printable ASCII symbols in code order)
  const SYMBOLS = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';
  const AMBIGUOUS = new Set(['0', 'O', '1', 'l', 'I']);

  const MIN_LENGTH = 8;
  const MAX_LENGTH = 256;
  const DEFAULT_LENGTH = 24;
  const APP_MIN_PASSPHRASE = 16;

  const DEFAULT_OPTIONS = Object.freeze({
    length: DEFAULT_LENGTH,
    upper: true,
    lower: true,
    digits: true,
    symbols: false,
    excludeAmbiguous: false,
    leading4Digits: false,
  });

  function filterAmbiguous(chars) {
    let out = '';
    for (let i = 0; i < chars.length; i++) {
      if (!AMBIGUOUS.has(chars[i])) {
        out += chars[i];
      }
    }
    return out;
  }

  function buildPools(options) {
    const opts = Object.assign({}, DEFAULT_OPTIONS, options || {});
    // Concatenate in fixed order: UPPER -> LOWER -> DIGITS -> SYMBOLS (code-point order, no duplicates)
    let rawPool = '';
    if (opts.upper) rawPool += UPPER;
    if (opts.lower) rawPool += LOWER;
    if (opts.digits) rawPool += DIGITS;
    if (opts.symbols) rawPool += SYMBOLS;

    const mainPool = opts.excludeAmbiguous ? filterAmbiguous(rawPool) : rawPool;
    const digitPool = opts.excludeAmbiguous ? filterAmbiguous(DIGITS) : DIGITS;

    return {
      mainPool,
      digitPool,
    };
  }

  function validateOptions(options) {
    const opts = Object.assign({}, DEFAULT_OPTIONS, options || {});
    const len = opts.length;
    if (typeof len !== 'number' || !Number.isInteger(len) || len < MIN_LENGTH || len > MAX_LENGTH) {
      return {
        ok: false,
        code: 'INVALID_LENGTH',
        message: '8〜256の整数を入力してください',
      };
    }

    const { mainPool, digitPool } = buildPools(opts);
    if (mainPool.length === 0) {
      return {
        ok: false,
        code: 'NO_CHARSET',
        message: '文字種を1つ以上選んでください',
      };
    }

    const warning =
      len < APP_MIN_PASSPHRASE ? 'このアプリのパスフレーズには短めです' : null;

    return {
      ok: true,
      length: len,
      mainPool,
      digitPool,
      leading4Digits: Boolean(opts.leading4Digits),
      warning,
    };
  }

  function defaultFillRandom(buf) {
    const cryptoObj = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
      throw new Error('Web Crypto unavailable');
    }
    cryptoObj.getRandomValues(buf);
  }

  function drawUnbiased(pool, count, fillRandomFn) {
    const N = pool.length;
    if (N < 1 || N > 256) {
      throw new RangeError('Pool size must be 1..256');
    }
    if (count === 0) return '';

    const fill = fillRandomFn || defaultFillRandom;
    const L = Math.floor(256 / N) * N;
    const chars = [];
    const chunkLen = Math.max(count * 2, 32);
    const buf = new Uint8Array(chunkLen);

    try {
      while (chars.length < count) {
        fill(buf);
        for (let i = 0; i < buf.length && chars.length < count; i++) {
          const b = buf[i];
          if (b < L) {
            chars.push(pool[b % N]);
          }
        }
      }
      return chars.join('');
    } catch (e) {
      chars.length = 0;
      const err = new Error('安全な乱数を取得できないため生成できません');
      err.code = 'RANDOM_FAILED';
      err.cause = e;
      throw err;
    } finally {
      buf.fill(0);
    }
  }

  function generatePassword(options, fillRandomFn) {
    const check = validateOptions(options);
    if (!check.ok) {
      return check;
    }

    try {
      let value = '';
      if (check.leading4Digits) {
        const prefix = drawUnbiased(check.digitPool, 4, fillRandomFn);
        const rest = drawUnbiased(check.mainPool, check.length - 4, fillRandomFn);
        value = prefix + rest;
      } else {
        value = drawUnbiased(check.mainPool, check.length, fillRandomFn);
      }
      return {
        ok: true,
        password: value,
        warning: check.warning,
        poolSize: check.mainPool.length,
        digitPoolSize: check.digitPool.length,
      };
    } catch (e) {
      return {
        ok: false,
        code: 'RANDOM_FAILED',
        message: '安全な乱数を取得できないため生成できません',
      };
    }
  }

  function canInsertIntoPassphrase(password) {
    if (typeof password !== 'string' || password.length === 0) {
      return {
        ok: false,
        code: 'EMPTY',
        message: '先にパスワードを生成してください',
      };
    }
    const scalarLen = Array.from(password).length;
    if (scalarLen < APP_MIN_PASSPHRASE) {
      return {
        ok: false,
        code: 'TOO_SHORT_FOR_APP',
        message: 'このアプリのパスフレーズには16文字以上が必要です',
      };
    }
    return { ok: true };
  }

  return Object.freeze({
    UPPER,
    LOWER,
    DIGITS,
    SYMBOLS,
    AMBIGUOUS,
    MIN_LENGTH,
    MAX_LENGTH,
    DEFAULT_LENGTH,
    APP_MIN_PASSPHRASE,
    DEFAULT_OPTIONS,
    buildPools,
    validateOptions,
    drawUnbiased,
    generatePassword,
    canInsertIntoPassphrase,
  });
});
