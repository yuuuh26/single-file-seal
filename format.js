(function (root, factory) {
  let limits;
  let names;
  if (typeof module !== 'undefined' && module.exports) {
    limits = require('./limits.js');
    names = require('./names.js');
  } else {
    limits = root.SealApp && root.SealApp.limits;
    names = root.SealApp && root.SealApp.names;
  }
  const api = factory(limits, names);
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.format = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function (limits, names) {
  'use strict';

  const MAGIC_BYTES = Object.freeze([0x59, 0x55, 0x55, 0x53, 0x45, 0x41, 0x4c, 0x31]); // "YUUSEAL1"
  const FORMAT_VERSION = 1; // U16
  const CIPHER_SUITE = 1; // U8
  const ARGON2_VERSION = 19; // 0x13, U8
  const ARGON2_MEMORY_KIB = 65536; // U32 (64 MiB)
  const ARGON2_ITERATIONS = 3; // U32
  const ARGON2_PARALLELISM = 1; // U8
  const ARGON2_SALT_LEN = 16; // U8

  // ASCII "YUUSEAL/file" (12 bytes)
  const AAD_PURPOSE_BYTES = Object.freeze([
    0x59, 0x55, 0x55, 0x53, 0x45, 0x41, 0x4c, 0x2f, 0x66, 0x69, 0x6c, 0x65,
  ]);
  const AAD_SIZE = 4 + AAD_PURPOSE_BYTES.length + limits.PREFIX_SIZE; // 58 B

  function buildPlaintext(nameUtf8Bytes, bodyBytes) {
    if (!(nameUtf8Bytes instanceof Uint8Array)) {
      throw new TypeError('nameUtf8Bytes must be Uint8Array');
    }
    if (!(bodyBytes instanceof Uint8Array)) {
      throw new TypeError('bodyBytes must be Uint8Array');
    }
    const nameLen = nameUtf8Bytes.byteLength;
    const bodyLen = bodyBytes.byteLength;
    if (nameLen > limits.MAX_NAME_BYTES) {
      throw new RangeError('Name UTF-8 byte length exceeds 255');
    }
    if (bodyLen > limits.HARD_LIMIT) {
      throw new RangeError('Body byte length exceeds 48 MiB');
    }
    const out = new Uint8Array(4 + nameLen + bodyLen);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    dv.setUint32(0, nameLen, false);
    out.set(nameUtf8Bytes, 4);
    out.set(bodyBytes, 4 + nameLen);
    return out;
  }

  function parsePlaintext(plaintextBytes) {
    if (!(plaintextBytes instanceof Uint8Array)) {
      return {
        ok: false,
        code: 'INVALID_INNER_FORMAT',
        message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
      };
    }
    const totalLen = plaintextBytes.byteLength;
    if (totalLen < 4) {
      return {
        ok: false,
        code: 'INVALID_INNER_FORMAT',
        message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
      };
    }
    const dv = new DataView(plaintextBytes.buffer, plaintextBytes.byteOffset, totalLen);
    const nameLen = dv.getUint32(0, false);
    if (nameLen > limits.MAX_NAME_BYTES || nameLen > totalLen - 4) {
      return {
        ok: false,
        code: 'INVALID_INNER_FORMAT',
        message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
      };
    }
    const bodyLen = totalLen - 4 - nameLen;
    if (bodyLen < 0 || bodyLen > limits.HARD_LIMIT) {
      return {
        ok: false,
        code: 'INVALID_INNER_FORMAT',
        message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
      };
    }
    const nameBytes = plaintextBytes.subarray(4, 4 + nameLen);
    const decoded = names.decodeStrictUtf8(nameBytes);
    if (!decoded.ok) {
      return {
        ok: false,
        code: 'INVALID_INNER_UTF8',
        message: '認証できましたが、中の名前または長さが規格外です。別の世代を選んでください',
      };
    }
    const bodyBytes = plaintextBytes.subarray(4 + nameLen);
    return {
      ok: true,
      nameLength: nameLen,
      bodyLength: bodyLen,
      nameBytes,
      nameString: decoded.text,
      bodyBytes,
    };
  }

  function buildPrefix(salt16, ciphertextLength) {
    if (!(salt16 instanceof Uint8Array) || salt16.byteLength !== ARGON2_SALT_LEN) {
      throw new TypeError('salt16 must be a 16-byte Uint8Array');
    }
    const maxCipherLen = 4 + limits.MAX_NAME_BYTES + limits.HARD_LIMIT;
    if (
      !Number.isSafeInteger(ciphertextLength) ||
      ciphertextLength < 4 ||
      ciphertextLength > maxCipherLen
    ) {
      throw new RangeError('ciphertextLength out of valid range');
    }
    const boxLen = limits.NONCE_SIZE + ciphertextLength + limits.TAG_SIZE;
    if (boxLen < limits.MIN_BOX_LEN || boxLen > limits.MAX_BOX_LEN) {
      throw new RangeError('boxLen out of valid range');
    }

    const prefix = new Uint8Array(limits.PREFIX_SIZE);
    const dv = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);

    for (let i = 0; i < MAGIC_BYTES.length; i++) {
      prefix[i] = MAGIC_BYTES[i];
    }
    dv.setUint16(8, FORMAT_VERSION, false);
    prefix[10] = CIPHER_SUITE;
    prefix[11] = ARGON2_VERSION;
    dv.setUint32(12, ARGON2_MEMORY_KIB, false);
    dv.setUint32(16, ARGON2_ITERATIONS, false);
    prefix[20] = ARGON2_PARALLELISM;
    prefix[21] = ARGON2_SALT_LEN;
    prefix.set(salt16, 22);
    dv.setUint32(38, boxLen, false);
    return prefix;
  }

  function buildAad(prefix42) {
    if (!(prefix42 instanceof Uint8Array) || prefix42.byteLength !== limits.PREFIX_SIZE) {
      throw new TypeError('prefix42 must be a 42-byte Uint8Array');
    }
    const aad = new Uint8Array(AAD_SIZE);
    const dv = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
    dv.setUint32(0, AAD_PURPOSE_BYTES.length, false);
    for (let i = 0; i < AAD_PURPOSE_BYTES.length; i++) {
      aad[4 + i] = AAD_PURPOSE_BYTES[i];
    }
    aad.set(prefix42, 4 + AAD_PURPOSE_BYTES.length);
    return aad;
  }

  function assembleSeal(prefix42, nonce12, ciphertextAndTag) {
    if (!(prefix42 instanceof Uint8Array) || prefix42.byteLength !== limits.PREFIX_SIZE) {
      throw new TypeError('prefix42 must be 42 bytes');
    }
    if (!(nonce12 instanceof Uint8Array) || nonce12.byteLength !== limits.NONCE_SIZE) {
      throw new TypeError('nonce12 must be 12 bytes');
    }
    if (!(ciphertextAndTag instanceof Uint8Array)) {
      throw new TypeError('ciphertextAndTag must be Uint8Array');
    }
    const dv = new DataView(prefix42.buffer, prefix42.byteOffset, prefix42.byteLength);
    const boxLen = dv.getUint32(38, false);
    const expectedCtTagLen = boxLen - limits.NONCE_SIZE;
    if (
      boxLen < limits.MIN_BOX_LEN ||
      boxLen > limits.MAX_BOX_LEN ||
      ciphertextAndTag.byteLength !== expectedCtTagLen
    ) {
      throw new RangeError('Mismatched box length during assembly');
    }
    const seal = new Uint8Array(limits.PREFIX_SIZE + boxLen);
    seal.set(prefix42, 0);
    seal.set(nonce12, limits.PREFIX_SIZE);
    seal.set(ciphertextAndTag, limits.PREFIX_SIZE + limits.NONCE_SIZE);
    return seal;
  }

  function inspectHeaderPrefix(prefixBytes, totalFileSize) {
    if (!(prefixBytes instanceof Uint8Array)) {
      return {
        ok: false,
        code: 'LENGTH_MISMATCH',
        message: 'ファイルの長さが形式と合いません。元の保存先から取り直してください',
      };
    }
    if (!Number.isSafeInteger(totalFileSize) || totalFileSize <= 0) {
      return {
        ok: false,
        code: 'LENGTH_MISMATCH',
        message: 'ファイルの長さが形式と合いません。元の保存先から取り直してください',
      };
    }

    // Check magic bytes up to available length (8 B)
    const magicCheckLen = Math.min(prefixBytes.byteLength, MAGIC_BYTES.length);
    for (let i = 0; i < magicCheckLen; i++) {
      if (prefixBytes[i] !== MAGIC_BYTES[i]) {
        return {
          ok: false,
          code: 'BAD_MAGIC',
          message: 'このアプリの暗号化ファイルではありません。選び直してください',
        };
      }
    }

    // Check overall size range and prefix completeness
    if (
      totalFileSize < limits.MIN_SEAL_SIZE ||
      totalFileSize > limits.MAX_SEAL_SIZE ||
      prefixBytes.byteLength < limits.PREFIX_SIZE
    ) {
      return {
        ok: false,
        code: 'LENGTH_MISMATCH',
        message: 'ファイルの長さが形式と合いません。元の保存先から取り直してください',
      };
    }

    const dv = new DataView(prefixBytes.buffer, prefixBytes.byteOffset, prefixBytes.byteLength);
    const formatVersion = dv.getUint16(8, false);
    const cipherSuite = prefixBytes[10];
    if (formatVersion !== FORMAT_VERSION || cipherSuite !== CIPHER_SUITE) {
      return {
        ok: false,
        code: 'UNSUPPORTED_VERSION',
        message: 'この版または暗号方式には対応していません。対応版を確認してください',
      };
    }

    const argon2Version = prefixBytes[11];
    const memoryKiB = dv.getUint32(12, false);
    const iterations = dv.getUint32(16, false);
    const parallelism = prefixBytes[20];
    const saltLen = prefixBytes[21];

    if (
      argon2Version !== ARGON2_VERSION ||
      memoryKiB !== ARGON2_MEMORY_KIB ||
      iterations !== ARGON2_ITERATIONS ||
      parallelism !== ARGON2_PARALLELISM ||
      saltLen !== ARGON2_SALT_LEN
    ) {
      return {
        ok: false,
        code: 'UNSUPPORTED_KDF',
        message: '鍵を作る条件が仕様と違います。別のファイルを選んでください',
      };
    }

    const boxLen = dv.getUint32(38, false);
    const expectedBoxLen = totalFileSize - limits.PREFIX_SIZE;
    if (
      boxLen < limits.MIN_BOX_LEN ||
      boxLen > limits.MAX_BOX_LEN ||
      boxLen !== expectedBoxLen
    ) {
      return {
        ok: false,
        code: 'LENGTH_MISMATCH',
        message: 'ファイルの長さが形式と合いません。元の保存先から取り直してください',
      };
    }

    return {
      ok: true,
      formatVersion,
      cipherSuite,
      argon2Version,
      memoryKiB,
      iterations,
      parallelism,
      saltLen,
      boxLen,
      ciphertextLen: boxLen - limits.NONCE_SIZE - limits.TAG_SIZE,
    };
  }

  function parseSealEnvelope(sealBytes) {
    if (!(sealBytes instanceof Uint8Array)) {
      return {
        ok: false,
        code: 'LENGTH_MISMATCH',
        message: 'ファイルの長さが形式と合いません。元の保存先から取り直してください',
      };
    }
    const prefixLen = Math.min(limits.PREFIX_SIZE, sealBytes.byteLength);
    const check = inspectHeaderPrefix(sealBytes.subarray(0, prefixLen), sealBytes.byteLength);
    if (!check.ok) {
      return check;
    }

    const prefix42 = sealBytes.subarray(0, limits.PREFIX_SIZE);
    const salt = sealBytes.subarray(22, 38);
    const nonce = sealBytes.subarray(42, 54);
    const ciphertextAndTag = sealBytes.subarray(54);
    const aad = buildAad(prefix42);

    return {
      ok: true,
      header: check,
      prefix42,
      salt,
      nonce,
      ciphertextLen: check.ciphertextLen,
      ciphertextAndTag,
      aad,
    };
  }

  return Object.freeze({
    MAGIC_BYTES,
    FORMAT_VERSION,
    CIPHER_SUITE,
    ARGON2_VERSION,
    ARGON2_MEMORY_KIB,
    ARGON2_ITERATIONS,
    ARGON2_PARALLELISM,
    ARGON2_SALT_LEN,
    AAD_PURPOSE_BYTES,
    AAD_SIZE,
    buildPlaintext,
    parsePlaintext,
    buildPrefix,
    buildAad,
    assembleSeal,
    inspectHeaderPrefix,
    parseSealEnvelope,
  });
});
