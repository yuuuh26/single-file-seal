(function (root, factory) {
  const limits =
    typeof module !== 'undefined' && module.exports
      ? require('./limits.js')
      : root.SealApp && root.SealApp.limits;
  const api = factory(limits);
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.names = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function (limits) {
  'use strict';

  const MAX_NAME_BYTES = limits ? limits.MAX_NAME_BYTES : 255;
  const encoder = new TextEncoder();
  const strictDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

  const RESERVED_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
  const ALL_UNICODE_WHITESPACE_RE = /^\p{White_Space}+$/u;

  function hasLoneSurrogate(str) {
    if (typeof str !== 'string') return true;
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        if (i + 1 >= str.length) return true;
        const next = str.charCodeAt(i + 1);
        if (next < 0xdc00 || next > 0xdfff) return true;
        i++;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        return true;
      }
    }
    return false;
  }

  function encodeStrictUtf8(str) {
    if (typeof str !== 'string') {
      return { ok: false, code: 'INVALID_TYPE', message: '文字列ではありません' };
    }
    if (hasLoneSurrogate(str)) {
      return { ok: false, code: 'LONE_SURROGATE', message: '不正な文字（孤立サロゲート）が含まれています' };
    }
    // TextEncoder does not normalize, trim, change case, convert newlines, or strip leading U+FEFF.
    return { ok: true, bytes: encoder.encode(str) };
  }

  function decodeStrictUtf8(bytes) {
    if (!(bytes instanceof Uint8Array)) {
      return { ok: false, code: 'INVALID_TYPE', message: 'バイト列ではありません' };
    }
    try {
      const text = strictDecoder.decode(bytes);
      if (hasLoneSurrogate(text)) {
        return { ok: false, code: 'INVALID_UTF8', message: '不正なUTF-8列です' };
      }
      return { ok: true, text };
    } catch (_) {
      return { ok: false, code: 'INVALID_UTF8', message: '不正なUTF-8列です' };
    }
  }

  function countScalarValues(str) {
    let count = 0;
    for (const _ch of str) {
      count++;
    }
    return count;
  }

  function validateInputFileName(rawName) {
    if (typeof rawName !== 'string') {
      return {
        ok: false,
        code: 'INVALID_NAME',
        message: 'ファイル名を取得できません。選び直してください',
      };
    }
    const encoded = encodeStrictUtf8(rawName);
    if (!encoded.ok) {
      return {
        ok: false,
        code: 'LONE_SURROGATE',
        message: 'ファイル名に不正な文字（孤立サロゲート）が含まれているため処理できません',
      };
    }
    if (encoded.bytes.byteLength > MAX_NAME_BYTES) {
      return {
        ok: false,
        code: 'NAME_TOO_LONG',
        byteLength: encoded.bytes.byteLength,
        message: 'ファイル名が長すぎます（UTF-8で255バイトまで）。短い名前に変更して選び直してください',
      };
    }
    return {
      ok: true,
      rawName,
      utf8Bytes: encoded.bytes,
      byteLength: encoded.bytes.byteLength,
    };
  }

  function isForbiddenRestoreCodePoint(cp) {
    // ASCII: / \ : * ? " < > |
    if (
      cp === 0x2f ||
      cp === 0x5c ||
      cp === 0x3a ||
      cp === 0x2a ||
      cp === 0x3f ||
      cp === 0x22 ||
      cp === 0x3c ||
      cp === 0x3e ||
      cp === 0x7c
    ) {
      return true;
    }
    // Control chars U+0000..001F, U+007F..009F
    if ((cp >= 0x0000 && cp <= 0x001f) || (cp >= 0x007f && cp <= 0x009f)) {
      return true;
    }
    // BiDi override/embedding/isolate controls U+202A..202E, U+2066..2069
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      return true;
    }
    return false;
  }

  function makeDuplicateExample(fileName) {
    // Insert " (1)" before the last extension dot (ignoring a leading dot like ".env")
    const lastDot = fileName.lastIndexOf('.');
    if (lastDot > 0 && lastDot < fileName.length - 1) {
      return fileName.slice(0, lastDot) + ' (1)' + fileName.slice(lastDot);
    }
    return fileName + ' (1)';
  }

  function sanitizeRestoreFileName(rawName) {
    const reasons = [];
    let replacedForbidden = false;
    let out = '';

    // Step 1: Replace forbidden characters and control/BiDi characters with "_"
    for (const ch of rawName) {
      const cp = ch.codePointAt(0);
      if (isForbiddenRestoreCodePoint(cp)) {
        out += '_';
        replacedForbidden = true;
      } else {
        out += ch;
      }
    }
    if (replacedForbidden) {
      reasons.push('保存先に不適切な記号または制御文字を下線（_）に置き換えました');
    }

    // Step 2: Strip all trailing ASCII spaces (0x20) and periods (.)
    let end = out.length;
    while (end > 0) {
      const c = out.charCodeAt(end - 1);
      if (c === 0x20 || c === 0x2e) {
        end--;
      } else {
        break;
      }
    }
    if (end !== out.length) {
      out = out.slice(0, end);
      reasons.push('末尾の半角空白またはピリオドを取り除きました');
    }

    // Step 3: Empty, ".", or ".." -> "restored.bin"
    if (out === '' || out === '.' || out === '..') {
      out = 'restored.bin';
      reasons.push('空または特殊なファイル名のため既定名（restored.bin）に変更しました');
    }

    // Step 4: Reserved device name check (substring before first '.', trailing ASCII spaces removed)
    const firstDot = out.indexOf('.');
    const basePart = firstDot === -1 ? out : out.slice(0, firstDot);
    let baseEnd = basePart.length;
    while (baseEnd > 0 && basePart.charCodeAt(baseEnd - 1) === 0x20) {
      baseEnd--;
    }
    const trimmedBase = basePart.slice(0, baseEnd);

    if (RESERVED_DEVICE_RE.test(trimmedBase)) {
      const prefixed = '_' + out;
      const prefixedBytes = encoder.encode(prefixed).byteLength;
      if (prefixedBytes <= MAX_NAME_BYTES) {
        out = prefixed;
      } else {
        // Exceeds 255 B when prepending '_': replace the first character (scalar) with '_'
        const scalars = Array.from(out);
        scalars[0] = '_';
        out = scalars.join('');
      }
      reasons.push('OSの予約名と衝突するため先頭を下線（_）で回避しました');
    }

    const changed = out !== rawName;
    return {
      candidateName: out,
      changed,
      reasons,
      duplicateExample: makeDuplicateExample(out),
    };
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function formatSealFileName(date, randomBytes4) {
    if (!(date instanceof Date) || Number.isNaN(date.getTime())) {
      throw new TypeError('Valid Date is required');
    }
    if (!(randomBytes4 instanceof Uint8Array) || randomBytes4.byteLength !== 4) {
      throw new TypeError('4-byte Uint8Array is required');
    }
    const yyyy = String(date.getFullYear()).padStart(4, '0');
    const mm = pad2(date.getMonth() + 1);
    const dd = pad2(date.getDate());
    const hh = pad2(date.getHours());
    const mi = pad2(date.getMinutes());
    const ss = pad2(date.getSeconds());

    let hex = '';
    for (let i = 0; i < 4; i++) {
      hex += randomBytes4[i].toString(16).toUpperCase().padStart(2, '0');
    }
    return `Seal-${yyyy}${mm}${dd}-${hh}${mi}${ss}-${hex}.yseal`;
  }

  function hasShortExactPeriod(scalars) {
    const len = scalars.length;
    for (let p = 2; p <= 4; p++) {
      if (len % p !== 0) continue;
      let match = true;
      for (let i = p; i < len; i++) {
        if (scalars[i] !== scalars[i % p]) {
          match = false;
          break;
        }
      }
      if (match) return true;
    }
    return false;
  }

  function validatePassphraseForCreate(pass1, pass2) {
    if (typeof pass1 !== 'string' || typeof pass2 !== 'string') {
      return { ok: false, code: 'INVALID_TYPE', message: 'パスフレーズを入力してください' };
    }
    if (hasLoneSurrogate(pass1) || hasLoneSurrogate(pass2)) {
      return {
        ok: false,
        code: 'LONE_SURROGATE',
        message: 'パスフレーズに不正な文字（孤立サロゲート）が含まれています',
      };
    }
    if (/[\r\n]/.test(pass1) || /[\r\n]/.test(pass2)) {
      return {
        ok: false,
        code: 'CONTAINS_NEWLINE',
        message: 'パスフレーズに改行は含められません。1行で入力してください',
      };
    }
    const scalars = Array.from(pass1);
    if (scalars.length < 16) {
      return {
        ok: false,
        code: 'TOO_SHORT',
        scalarLength: scalars.length,
        message: 'パスフレーズは16文字以上（Unicode文字数）で入力してください',
      };
    }
    if (ALL_UNICODE_WHITESPACE_RE.test(pass1)) {
      return {
        ok: false,
        code: 'ALL_WHITESPACE',
        message: '空白だけのパスフレーズは使えません',
      };
    }
    let allIdentical = true;
    for (let i = 1; i < scalars.length; i++) {
      if (scalars[i] !== scalars[0]) {
        allIdentical = false;
        break;
      }
    }
    if (allIdentical) {
      return {
        ok: false,
        code: 'ALL_IDENTICAL',
        message: '同じ文字だけのパスフレーズは使えません',
      };
    }
    if (pass1 !== pass2) {
      return {
        ok: false,
        code: 'CONFIRM_MISMATCH',
        message: '確認用のパスフレーズが一致しません',
      };
    }

    const warning = hasShortExactPeriod(scalars)
      ? '繰り返しは推測されやすいため、無関係な語を組み合わせてください'
      : null;

    return {
      ok: true,
      scalarLength: scalars.length,
      warning,
    };
  }

  function validatePassphraseForDecrypt(pass) {
    if (typeof pass !== 'string') {
      return { ok: false, code: 'INVALID_TYPE', message: 'パスフレーズを入力してください' };
    }
    if (hasLoneSurrogate(pass)) {
      return {
        ok: false,
        code: 'LONE_SURROGATE',
        message: 'パスフレーズに不正な文字（孤立サロゲート）が含まれています',
      };
    }
    if (pass.length === 0) {
      return {
        ok: false,
        code: 'EMPTY',
        message: 'パスフレーズを入力してください',
      };
    }
    return { ok: true };
  }

  return Object.freeze({
    hasLoneSurrogate,
    encodeStrictUtf8,
    decodeStrictUtf8,
    countScalarValues,
    validateInputFileName,
    sanitizeRestoreFileName,
    makeDuplicateExample,
    formatSealFileName,
    validatePassphraseForCreate,
    validatePassphraseForDecrypt,
  });
});
