(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.limits = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const MIB = 1048576; // 1,048,576 B (2^20)
  const GUARANTEE_LIMIT = 32 * MIB; // 33,554,432 B
  const HARD_LIMIT = 48 * MIB; // 50,331,648 B

  const MAX_NAME_BYTES = 255;
  const HEADER_SIZE = 38;
  const BOX_LEN_SIZE = 4;
  const PREFIX_SIZE = HEADER_SIZE + BOX_LEN_SIZE; // 42 B
  const NONCE_SIZE = 12;
  const TAG_SIZE = 16;
  const PLAIN_NAME_LEN_SIZE = 4;
  const OVERHEAD_SIZE = PREFIX_SIZE + NONCE_SIZE + PLAIN_NAME_LEN_SIZE + TAG_SIZE; // 74 B

  const MIN_BOX_LEN = NONCE_SIZE + PLAIN_NAME_LEN_SIZE + TAG_SIZE; // 32 B
  const MAX_BOX_LEN = MIN_BOX_LEN + MAX_NAME_BYTES + HARD_LIMIT; // 50,331,935 B

  const MIN_SEAL_SIZE = OVERHEAD_SIZE; // 74 B
  const MAX_SEAL_SIZE = OVERHEAD_SIZE + MAX_NAME_BYTES + HARD_LIMIT; // 50,331,977 B

  function isValidByteCount(n) {
    return typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
  }

  function formatMiB(bytes) {
    if (!isValidByteCount(bytes)) return '0.00 MiB';
    return (bytes / MIB).toFixed(2) + ' MiB';
  }

  function ceilMiB1(bytes) {
    if (!isValidByteCount(bytes) || bytes === 0) return '0.0';
    return (Math.ceil((bytes / MIB) * 10) / 10).toFixed(1);
  }

  function formatByteCount(bytes) {
    if (!isValidByteCount(bytes)) return '0 B';
    return bytes.toLocaleString('en-US') + ' B（' + formatMiB(bytes) + '）';
  }

  function classifyEncryptSize(byteLength) {
    if (!isValidByteCount(byteLength)) {
      return {
        ok: false,
        tier: 'reject',
        code: 'INVALID_SIZE',
        bytes: 0,
        mibText: '0.00 MiB',
        message: 'ファイルサイズを取得できません。選び直してください。',
      };
    }
    const mibText = formatMiB(byteLength);
    if (byteLength <= GUARANTEE_LIMIT) {
      return {
        ok: true,
        tier: 'ok',
        code: 'OK',
        bytes: byteLength,
        mibText,
        message: '32 MiB以内（実機保証目標域）',
      };
    }
    if (byteLength <= HARD_LIMIT) {
      return {
        ok: true,
        tier: 'warn',
        code: 'OVER_GUARANTEE_LIMIT',
        bytes: byteLength,
        mibText,
        message: '32 MiBを超えます。メモリ不足で中断することがあります',
      };
    }
    return {
      ok: false,
      tier: 'reject',
      code: 'OVER_HARD_LIMIT',
      bytes: byteLength,
      mibText,
      message: '48 MiBを超えています。端末のメモリ不足を避けるため処理できません。小さいファイルを選んでください',
    };
  }

  function classifyDecryptOuterSize(fileSize) {
    if (!isValidByteCount(fileSize) || fileSize < MIN_SEAL_SIZE || fileSize > MAX_SEAL_SIZE) {
      return {
        ok: false,
        tier: 'reject',
        code: 'LENGTH_MISMATCH',
        bytes: isValidByteCount(fileSize) ? fileSize : 0,
        upperPlainSize: 0,
        mibText: formatMiB(isValidByteCount(fileSize) ? fileSize : 0),
        message: 'ファイルの長さが形式と合いません。元の保存先から取り直してください',
      };
    }
    const upperPlainSize = fileSize - OVERHEAD_SIZE;
    const mibText = formatMiB(fileSize);
    if (upperPlainSize > GUARANTEE_LIMIT) {
      return {
        ok: true,
        tier: 'warn',
        code: 'MAY_EXCEED_GUARANTEE_LIMIT',
        bytes: fileSize,
        upperPlainSize,
        mibText,
        message: '名前を含むため32 MiBを超える可能性があります',
      };
    }
    return {
      ok: true,
      tier: 'ok',
      code: 'OK',
      bytes: fileSize,
      upperPlainSize,
      mibText,
      message: '32 MiB以内（実機保証目標域）',
    };
  }

  function classifyDecryptedBodySize(bodySize) {
    if (!isValidByteCount(bodySize) || bodySize > HARD_LIMIT) {
      return {
        ok: false,
        tier: 'reject',
        code: 'BODY_TOO_LARGE',
        bytes: isValidByteCount(bodySize) ? bodySize : 0,
        mibText: formatMiB(isValidByteCount(bodySize) ? bodySize : 0),
        message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
      };
    }
    const mibText = formatMiB(bodySize);
    if (bodySize > GUARANTEE_LIMIT) {
      return {
        ok: true,
        tier: 'warn',
        code: 'OVER_GUARANTEE_LIMIT',
        bytes: bodySize,
        mibText,
        message: '原本サイズが32 MiBを超えています',
      };
    }
    return {
      ok: true,
      tier: 'ok',
      code: 'OK',
      bytes: bodySize,
      mibText,
      message: '32 MiB以内（実機保証目標域）',
    };
  }

  return Object.freeze({
    MIB,
    GUARANTEE_LIMIT,
    HARD_LIMIT,
    MAX_NAME_BYTES,
    HEADER_SIZE,
    BOX_LEN_SIZE,
    PREFIX_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    PLAIN_NAME_LEN_SIZE,
    OVERHEAD_SIZE,
    MIN_BOX_LEN,
    MAX_BOX_LEN,
    MIN_SEAL_SIZE,
    MAX_SEAL_SIZE,
    formatMiB,
    ceilMiB1,
    formatByteCount,
    classifyEncryptSize,
    classifyDecryptOuterSize,
    classifyDecryptedBodySize,
  });
});
