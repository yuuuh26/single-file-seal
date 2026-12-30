(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.buildMeta = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  // Values below are kept synchronized by tools/update-integrity.js
  return Object.freeze({
    APP_NAME: 'ファイルひと包み',
    REPO_NAME: 'single-file-seal',
    APP_VERSION: '1.0.0',
    FORMAT_VERSION: 1,
    REQUIREMENTS_VERSION: '0.2',
    BUILD_ID: '1.0.0-20261230-6',
    PUBLIC_URL: 'https://yuuuh26.github.io/single-file-seal/', // GitHub Pages deployment
    // BEGIN_GENERATED_META
    TOTAL_BYTES: 290517,
    CRYPTO_BYTES: 30094,
    ASSET_COUNT: 20,
    // END_GENERATED_META
  });
});
