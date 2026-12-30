(function (root, factory) {
  let limits;
  let names;
  let format;
  if (typeof module !== 'undefined' && module.exports) {
    limits = require('./limits.js');
    names = require('./names.js');
    format = require('./format.js');
  } else {
    limits = root.SealApp && root.SealApp.limits;
    names = root.SealApp && root.SealApp.names;
    format = root.SealApp && root.SealApp.format;
  }
  const api = factory(limits, names, format);
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.fileIo = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function (limits, names, format) {
  'use strict';

  function validateDroppedDataTransfer(dataTransfer) {
    if (!dataTransfer) {
      return { ok: false, code: 'NOT_A_FILE', message: 'ファイルではありません。1つのファイルを選んでください' };
    }
    const items = dataTransfer.items;
    if (items && items.length > 0) {
      if (items.length > 1) {
        return {
          ok: false,
          code: 'MULTIPLE_FILES',
          message: '一度に扱えるのは1つのファイルだけです。1つだけ選び直してください',
        };
      }
      const item = items[0];
      if (item.kind !== 'file') {
        return {
          ok: false,
          code: 'NOT_A_FILE',
          message: 'ファイル以外は扱えません。1つのファイルを選んでください',
        };
      }
      if (typeof item.webkitGetAsEntry === 'function') {
        const entry = item.webkitGetAsEntry();
        if (entry && entry.isDirectory) {
          return {
            ok: false,
            code: 'DIRECTORY_NOT_SUPPORTED',
            message: 'フォルダは扱えません。中のファイルを1つ選んでください',
          };
        }
      }
    }

    const files = dataTransfer.files;
    if (!files || files.length === 0) {
      return {
        ok: false,
        code: 'NOT_A_FILE',
        message: 'ファイルを認識できませんでした。1つのファイルを選んでください',
      };
    }
    if (files.length > 1) {
      return {
        ok: false,
        code: 'MULTIPLE_FILES',
        message: '一度に扱えるのは1つのファイルだけです。1つだけ選び直してください',
      };
    }
    return { ok: true, file: files[0] };
  }

  function validateFileList(fileList) {
    if (!fileList || fileList.length === 0) {
      return { ok: false, cancelled: true };
    }
    if (fileList.length > 1) {
      return {
        ok: false,
        code: 'MULTIPLE_FILES',
        message: '一度に扱えるのは1つのファイルだけです。1つだけ選び直してください',
      };
    }
    return { ok: true, file: fileList[0] };
  }

  async function readHeaderPrefix(file) {
    try {
      const sliceLen = Math.min(limits.PREFIX_SIZE, file.size);
      const buf = await file.slice(0, sliceLen).arrayBuffer();
      return { ok: true, bytes: new Uint8Array(buf) };
    } catch (_) {
      return {
        ok: false,
        code: 'READ_FAILED',
        message: 'ファイルを読み取れません。選び直してください',
      };
    }
  }

  async function inspectSelectedFile(file, mode) {
    if (!file || typeof file.size !== 'number' || typeof file.name !== 'string') {
      return {
        ok: false,
        code: 'NOT_A_FILE',
        message: 'ファイルを取得できませんでした。選び直してください',
      };
    }

    if (mode === 'encrypt') {
      const nameCheck = names.validateInputFileName(file.name);
      if (!nameCheck.ok) {
        return { ok: false, code: nameCheck.code, message: nameCheck.message };
      }
      const sizeCheck = limits.classifyEncryptSize(file.size);
      if (!sizeCheck.ok) {
        return { ok: false, code: sizeCheck.code, message: sizeCheck.message };
      }
      return {
        ok: true,
        file,
        meta: {
          displayName: file.name,
          byteLength: file.size,
          sizeTier: sizeCheck.tier,
          warningMessage: sizeCheck.tier === 'warn' ? sizeCheck.message : null,
        },
      };
    }

    if (mode === 'decrypt') {
      // Read ONLY the first 42 bytes first so invalid/oversized files are rejected without full-file read!
      const prefixRes = await readHeaderPrefix(file);
      if (!prefixRes.ok) {
        return prefixRes;
      }
      const headerCheck = format.inspectHeaderPrefix(prefixRes.bytes, file.size);
      if (!headerCheck.ok) {
        return { ok: false, code: headerCheck.code, message: headerCheck.message };
      }
      const outerSize = limits.classifyDecryptOuterSize(file.size);
      if (!outerSize.ok) {
        return { ok: false, code: outerSize.code, message: outerSize.message };
      }
      return {
        ok: true,
        file,
        meta: {
          displayName: file.name,
          byteLength: file.size,
          sizeTier: outerSize.tier,
          warningMessage: outerSize.tier === 'warn' ? outerSize.message : null,
        },
      };
    }

    return { ok: false, code: 'INVALID_MODE', message: '不明なモードです' };
  }

  // Trigger a single download of verified bytes as generic binary (application/octet-stream).
  // Revokes the temporary object URL on the very next macrotask AND on pagehide (DESIGN.md 6.1).
  function createDownloadController() {
    let activeUrl = null;
    let revokeTimer = null;

    function revokeNow() {
      if (revokeTimer !== null) {
        clearTimeout(revokeTimer);
        revokeTimer = null;
      }
      if (activeUrl !== null) {
        try {
          URL.revokeObjectURL(activeUrl);
        } catch (_) {
          // ignore
        }
        activeUrl = null;
      }
    }

    function deliver(bytes, filename) {
      revokeNow();

      let blob;
      let url;
      try {
        blob = new Blob([bytes], { type: 'application/octet-stream' });
        url = URL.createObjectURL(blob);
      } catch (_) {
        return { ok: false, stage: 'before_start' };
      }

      activeUrl = url;
      try {
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.rel = 'noopener';
        a.className = 'visually-hidden';
        document.body.appendChild(a);
        a.click();
        a.remove();
      } catch (_) {
        revokeNow();
        return { ok: false, stage: 'after_start' };
      }

      // Revoke in the next task after handing off to the browser (DESIGN.md 6.1)
      revokeTimer = setTimeout(() => {
        revokeNow();
      }, 0);

      blob = null;
      return { ok: true };
    }

    return {
      deliver,
      revokeNow,
    };
  }

  return Object.freeze({
    validateDroppedDataTransfer,
    validateFileList,
    readHeaderPrefix,
    inspectSelectedFile,
    createDownloadController,
  });
});
