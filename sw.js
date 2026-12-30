'use strict';

// Managed by tools/update-integrity.js
const CACHE_PREFIX = 'single-file-seal-';
// BEGIN_GENERATED_MANIFEST
const BUILD_ID = '1.0.0-20261230-6';
const CACHE_NAME = 'single-file-seal-1.0.0-20261230-6';
const ASSETS = [
  { path: './index.html', bytes: 11043, sha256: '6867228abb40b4478f8d564111f1fe19f6b767bf60a74cd34447f566a352ecab' },
  { path: './app.css', bytes: 9494, sha256: 'a64b42ed91f9202f2355a1c5acfa4c153c3c1d73e0ec18c9c0610d057a32448b' },
  { path: './build-meta.js', bytes: 825, sha256: '4fc8d5fbda3d540204cb44b1ea24d53dc6c007d28ef6c97d31da7101400453dd' },
  { path: './limits.js', bytes: 5320, sha256: '82ae2a79ce2336a1d53742cf8fc7007379c6eef7687f6378e84169bda9c5d5f0' },
  { path: './names.js', bytes: 10904, sha256: 'a76c1cc5c0630bf4ba4719a6404e47cf7f40d52dc7a975e9ed6922dc55cb2e23' },
  { path: './format.js', bytes: 11475, sha256: 'cf4aa1eda74a24d036b16816753d196728e9ca3d0f1f28737c862e76137ff515' },
  { path: './crypto.js', bytes: 7220, sha256: 'e40dd698e9179c16b2b00012fd68bc3751de53c142dd6a9da89daa415eef894a' },
  { path: './verify.js', bytes: 10693, sha256: '0c462f17697c105160e92cff20d6063c8f9dbf1ef7fb8f78f8a331f09138d0ce' },
  { path: './password-gen.js', bytes: 5612, sha256: 'df14170ea4ebc9b6357f41e60ce9dfa6c273747d6ad97b4ceba5527cb43a53c1' },
  { path: './state.js', bytes: 10623, sha256: 'c76768abdffb76fceb3dbb1e1a89d80b4f5932af052dfede86b87e06e451dde0' },
  { path: './file-io.js', bytes: 6951, sha256: '563fcf24ed6a609c331540fd2015917c56cf6f7409a706d932875a80c98bbd8b' },
  { path: './ui.js', bytes: 50438, sha256: '80eeadf56766b9cd167a55a587d8938bc4372cd1fee3791b3e8bc12ccf04c406' },
  { path: './job.worker.js', bytes: 9880, sha256: '85e64f5952dee071190651e26baf7ab12e848b9dba79f375ee3078eb687e434e' },
  { path: './vendor/hash-wasm-argon2.umd.min.js', bytes: 30094, sha256: 'acfe11b015852f593aaddc51116f71dc7850e4551e6b34d42c1f88cf39635f03' },
  { path: './vendor/hash-wasm-LICENSE.txt', bytes: 1630, sha256: 'c14dea172f72f2714284a0ac2ab1b00b5352a01409d58255a46227ffc541debd' },
  { path: './manifest.webmanifest', bytes: 775, sha256: 'd6fbb9474c34dfab9075a14e0a6196fbd4f1f43b6027f036832104f4a040fb93' },
  { path: './icons/icon-192.png', bytes: 15745, sha256: 'c98b73a93869ce81b980ecfe3f32882debd580ad74a665710670176269da1996' },
  { path: './icons/icon-512.png', bytes: 49414, sha256: 'a300fb1ddb812dc01fb7274292fc77cd898da9d8030f042f1d259aba4fa8c4d2' },
  { path: './icons/icon-maskable-512.png', bytes: 34519, sha256: '643b8d398429bad704f1162acc13650acf192e79b6dc2ffa7920d1b00a22c1cc' },
  { path: './FORMAT.md', bytes: 7862, sha256: '01e186f40408f97124bb33045be9fca397489fa0df317b10cf18eda6baa9f9f7' },
];
// END_GENERATED_MANIFEST

const MIME_BY_EXT = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.png': 'image/png',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

function guessContentType(path) {
  const dot = path.lastIndexOf('.');
  if (dot === -1) return 'application/octet-stream';
  return MIME_BY_EXT[path.slice(dot)] || 'application/octet-stream';
}

async function sha256Hex(arrayBuffer) {
  const digest = await self.crypto.subtle.digest('SHA-256', arrayBuffer);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i++) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function getScopeBase() {
  return self.registration ? self.registration.scope : self.location.href;
}

function canonicalAssetUrl(relPath) {
  return new URL(relPath, getScopeBase()).href;
}

function buildKnownAssetMap() {
  const map = new Map();
  for (const asset of ASSETS) {
    map.set(canonicalAssetUrl(asset.path), asset);
  }
  // Map scope root "./" to "./index.html"
  const rootUrl = canonicalAssetUrl('./');
  const indexAsset = ASSETS.find((a) => a.path === './index.html');
  if (indexAsset) {
    map.set(rootUrl, indexAsset);
  }
  return map;
}

const GEN_PREFIX = CACHE_NAME + '-gen-';
const STAGING_PREFIX = CACHE_NAME + '-staging-';
let stagingSeq = 0;
let precacheQueue = Promise.resolve();
const inProgressTargets = new Set();

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  self.crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function parseActiveCacheGen(name) {
  if (name === CACHE_NAME) return 0;
  if (typeof name === 'string' && name.startsWith(GEN_PREFIX)) {
    const suffix = name.slice(GEN_PREFIX.length);
    const m = /^([1-9][0-9]*)(?:-[0-9a-f]+)?$/.exec(suffix);
    if (m) {
      return Number(m[1]);
    }
  }
  return -1;
}

function isCurrentBuildActiveCacheName(name) {
  return parseActiveCacheGen(name) >= 0;
}

async function isCacheComplete(cache) {
  if (!(await cache.match(canonicalAssetUrl('./')))) {
    return false;
  }
  for (const asset of ASSETS) {
    if (!(await cache.match(canonicalAssetUrl(asset.path)))) {
      return false;
    }
  }
  return true;
}

async function isCacheVerifiedComplete(cache) {
  const indexAsset = ASSETS.find((a) => a.path === './index.html');
  if (!indexAsset) {
    return false;
  }
  const rootMatch = await cache.match(canonicalAssetUrl('./'));
  if (!rootMatch) {
    return false;
  }
  try {
    const rootBuf = await rootMatch.arrayBuffer();
    if (
      rootBuf.byteLength !== indexAsset.bytes ||
      (await sha256Hex(rootBuf)) !== indexAsset.sha256
    ) {
      return false;
    }
  } catch (_) {
    return false;
  }
  for (const asset of ASSETS) {
    const match = await cache.match(canonicalAssetUrl(asset.path));
    if (!match) {
      return false;
    }
    try {
      const buf = await match.arrayBuffer();
      if (buf.byteLength !== asset.bytes || (await sha256Hex(buf)) !== asset.sha256) {
        return false;
      }
    } catch (_) {
      return false;
    }
  }
  return true;
}

async function resolveActiveCacheName() {
  const names = await self.caches.keys();
  const allCandidates = names
    .filter(isCurrentBuildActiveCacheName)
    .sort((a, b) => parseActiveCacheGen(b) - parseActiveCacheGen(a));
  if (allCandidates.length === 0) return null;

  const readyCandidates = allCandidates.filter((name) => !inProgressTargets.has(name));
  const candidates = readyCandidates.length > 0 ? readyCandidates : allCandidates;
  if (candidates.length === 1) return candidates[0];

  // Prefer the newest generation that contains all expected entries (including root './')
  for (const name of candidates) {
    const cache = await self.caches.open(name);
    if (await isCacheComplete(cache)) return name;
  }
  // Fallback to newest generation that still has boot root './'
  for (const name of candidates) {
    const cache = await self.caches.open(name);
    if (await cache.match(canonicalAssetUrl('./'))) return name;
  }
  return candidates[0];
}

// Serialize all precache / reprepare runs within this Service Worker so concurrent runs cannot race (M3)
function precacheAndVerifyAll() {
  const run = precacheQueue.then(
    () => precacheAndVerifyAllInternal(),
    () => precacheAndVerifyAllInternal()
  );
  precacheQueue = run.then(
    () => {},
    () => {}
  );
  return run;
}

async function precacheAndVerifyAllInternal() {
  const commitToken = randomHex(8);
  const stagingName = STAGING_PREFIX + Date.now() + '-' + (++stagingSeq) + '-' + commitToken;
  const verifiedEntries = [];

  // Stage 1: Fetch, verify byte length & SHA-256, and write ONLY to isolated staging cache (M3)
  try {
    const stagingCache = await self.caches.open(stagingName);
    for (const asset of ASSETS) {
      const fetchUrl = new URL(asset.path, getScopeBase());
      fetchUrl.searchParams.set('v', BUILD_ID);

      const res = await fetch(fetchUrl.href, { cache: 'reload', credentials: 'same-origin' });
      if (!res || !res.ok) {
        throw new Error('Fetch failed for ' + asset.path);
      }
      const buf = await res.arrayBuffer();
      if (buf.byteLength !== asset.bytes) {
        throw new Error('Byte length mismatch for ' + asset.path);
      }
      const digest = await sha256Hex(buf);
      if (digest !== asset.sha256) {
        throw new Error('SHA-256 mismatch for ' + asset.path);
      }

      const contentType = res.headers.get('Content-Type') || guessContentType(asset.path);
      const cleanRes = new Response(buf, {
        status: 200,
        statusText: 'OK',
        headers: {
          'Content-Type': contentType,
          'X-Seal-Build-Id': BUILD_ID,
        },
      });

      const keyUrl = canonicalAssetUrl(asset.path);
      await stagingCache.put(keyUrl, cleanRes.clone());
      if (asset.path === './index.html') {
        await stagingCache.put(canonicalAssetUrl('./'), cleanRes.clone());
      }

      verifiedEntries.push({
        path: asset.path,
        keyUrl,
        buf,
        contentType,
      });
    }
  } catch (err) {
    // Discard ONLY the incomplete staging cache; existing healthy cache stays untouched
    await self.caches.delete(stagingName);
    throw err;
  }

  // Stage 2: Snapshot existing same-build generations before commit, write unique target generation, then verify & prune ONLY pre-existing generations (M3)
  const existingNames = await self.caches.keys();
  const preExistingActiveNames = existingNames.filter(isCurrentBuildActiveCacheName);
  let maxGen = -1;
  for (const name of preExistingActiveNames) {
    const g = parseActiveCacheGen(name);
    if (g > maxGen) maxGen = g;
  }
  const targetName =
    maxGen < 0 ? CACHE_NAME : GEN_PREFIX + (maxGen + 1) + '-' + commitToken;
  const isUniqueTarget = targetName !== CACHE_NAME;

  inProgressTargets.add(targetName);
  try {
    const targetCache = await self.caches.open(targetName);
    let rootCleanRes = null;
    for (const entry of verifiedEntries) {
      const cleanRes = new Response(entry.buf, {
        status: 200,
        statusText: 'OK',
        headers: {
          'Content-Type': entry.contentType,
          'X-Seal-Build-Id': BUILD_ID,
          'X-Seal-Commit-Id': commitToken,
        },
      });
      await targetCache.put(entry.keyUrl, cleanRes.clone());
      if (entry.path === './index.html') {
        rootCleanRes = cleanRes;
      }
    }
    // Write boot root './' last so an incomplete target generation is never mistaken for committed
    if (rootCleanRes) {
      await targetCache.put(canonicalAssetUrl('./'), rootCleanRes);
    }
  } catch (err) {
    // Delete ONLY this run's own uncommitted generation; never delete a generation committed by another run
    if (isUniqueTarget) {
      await self.caches.delete(targetName);
    } else if (await self.caches.has(targetName)) {
      const maybeOther = await self.caches.open(targetName);
      const rootEntry = await maybeOther.match(canonicalAssetUrl('./'));
      const ownerId = rootEntry && rootEntry.headers ? rootEntry.headers.get('X-Seal-Commit-Id') : null;
      const ownedByOtherCompleted =
        ownerId !== null && ownerId !== commitToken && (await isCacheComplete(maybeOther));
      if (!ownedByOtherCompleted) {
        await self.caches.delete(targetName);
      }
    }
    await self.caches.delete(stagingName);
    throw err;
  } finally {
    inProgressTargets.delete(targetName);
  }

  // Remove this run's temporary staging cache first
  await self.caches.delete(stagingName);

  // Before pruning, confirm this run's target generation still exists and contains the full verified asset set (M3)
  const targetExistsBefore = await self.caches.has(targetName);
  let targetComplete = false;
  if (targetExistsBefore) {
    const committedCache = await self.caches.open(targetName);
    targetComplete = await isCacheVerifiedComplete(committedCache);
  }
  if (!targetExistsBefore || !targetComplete || !(await self.caches.has(targetName))) {
    if (isUniqueTarget && (await self.caches.has(targetName))) {
      await self.caches.delete(targetName);
    }
    throw new Error('Committed cache generation missing or incomplete before cleanup');
  }

  // Prune ONLY same-build generations that already existed when this commit started; never delete generations created afterwards
  for (const name of preExistingActiveNames) {
    if (name !== targetName) {
      await self.caches.delete(name);
    }
  }
}

async function inspectActiveCache() {
  const activeName = await resolveActiveCacheName();
  if (!activeName) {
    return {
      buildId: BUILD_ID,
      cacheName: CACHE_NAME,
      presentCount: 0,
      reverifiedCount: 0,
      verifiedCount: 0,
      rootPresent: false,
      rootVerified: false,
      totalCount: ASSETS.length,
      allPresent: false,
      allVerified: false,
    };
  }

  const cache = await self.caches.open(activeName);
  let presentCount = 0;
  let reverifiedCount = 0;
  for (const asset of ASSETS) {
    const match = await cache.match(canonicalAssetUrl(asset.path));
    if (!match) continue;
    presentCount++;
    try {
      const buf = await match.arrayBuffer();
      if (buf.byteLength === asset.bytes && (await sha256Hex(buf)) === asset.sha256) {
        reverifiedCount++;
      }
    } catch (_) {
      // Counted as present, NOT reverified
    }
  }

  const indexAsset = ASSETS.find((a) => a.path === './index.html');
  let rootPresent = false;
  let rootVerified = false;
  if (indexAsset) {
    const rootMatch = await cache.match(canonicalAssetUrl('./'));
    if (rootMatch) {
      rootPresent = true;
      try {
        const rootBuf = await rootMatch.arrayBuffer();
        if (
          rootBuf.byteLength === indexAsset.bytes &&
          (await sha256Hex(rootBuf)) === indexAsset.sha256
        ) {
          rootVerified = true;
        }
      } catch (_) {
        rootVerified = false;
      }
    }
  }

  return {
    buildId: BUILD_ID,
    cacheName: activeName,
    presentCount,
    reverifiedCount,
    verifiedCount: reverifiedCount,
    rootPresent,
    rootVerified,
    totalCount: ASSETS.length,
    allPresent: presentCount === ASSETS.length && ASSETS.length > 0 && rootPresent,
    allVerified: reverifiedCount === ASSETS.length && ASSETS.length > 0 && rootVerified,
  };
}

self.addEventListener('install', (event) => {
  // No forced activation: updates wait until all tabs of the old build are closed (DESIGN.md 1.2)
  event.waitUntil(precacheAndVerifyAll());
});

self.addEventListener('activate', (event) => {
  // No forced control takeover of existing tabs of an older build (DESIGN.md 1.2)
  event.waitUntil(
    (async () => {
      const activeName = await resolveActiveCacheName();
      const names = await self.caches.keys();
      for (const name of names) {
        if (name.startsWith(CACHE_PREFIX) && name !== activeName) {
          await self.caches.delete(name);
        }
      }
    })()
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (!req || req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  const scopeUrl = new URL(getScopeBase());
  if (!url.pathname.startsWith(scopeUrl.pathname)) return;

  // Canonical lookup without query string
  const canonicalUrl = url.origin + url.pathname;
  const knownMap = buildKnownAssetMap();
  const asset = knownMap.get(canonicalUrl);
  if (!asset) {
    return;
  }

  // Known asset with mismatched build version: return explicit error instead of falling through to network (m2)
  const vParam = url.searchParams.get('v');
  if (vParam !== null && vParam !== BUILD_ID) {
    event.respondWith(
      Promise.resolve(
        new Response('Build version mismatch for ' + asset.path + ' (expected ' + BUILD_ID + ')', {
          status: 409,
          statusText: 'Conflict',
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'X-Seal-Version-Mismatch': '1',
            'X-Seal-Build-Id': BUILD_ID,
          },
        })
      )
    );
    return;
  }

  event.respondWith(
    (async () => {
      const activeName = await resolveActiveCacheName();
      if (!activeName) {
        return new Response('Cache missing for build ' + BUILD_ID, {
          status: 503,
          statusText: 'Service Unavailable',
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'X-Seal-Cache-Miss': '1',
            'X-Seal-Build-Id': BUILD_ID,
          },
        });
      }
      const cache = await self.caches.open(activeName);
      const cached = await cache.match(canonicalUrl);
      if (!cached) {
        // Cache loss for a known static asset: do not silently mix versions; signal miss clearly
        return new Response('Cache entry missing for build ' + BUILD_ID, {
          status: 503,
          statusText: 'Service Unavailable',
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'X-Seal-Cache-Miss': '1',
            'X-Seal-Build-Id': BUILD_ID,
          },
        });
      }

      // Re-verify byte length and SHA-256 before serving cached asset (m2)
      const buf = await cached.arrayBuffer();
      if (buf.byteLength !== asset.bytes || (await sha256Hex(buf)) !== asset.sha256) {
        return new Response('Integrity mismatch for cached asset in build ' + BUILD_ID, {
          status: 503,
          statusText: 'Service Unavailable',
          headers: {
            'Content-Type': 'text/plain; charset=utf-8',
            'X-Seal-Integrity-Error': '1',
            'X-Seal-Build-Id': BUILD_ID,
          },
        });
      }

      return new Response(buf, {
        status: 200,
        statusText: 'OK',
        headers: cached.headers,
      });
    })()
  );
});

self.addEventListener('message', (event) => {
  const data = event && event.data;
  const port = event && event.ports && event.ports[0];
  if (!data || !port) return;

  if (data.type === 'GET_STATUS') {
    event.waitUntil(
      (async () => {
        const status = await inspectActiveCache();
        port.postMessage(status);
      })()
    );
  } else if (data.type === 'REPREPARE') {
    event.waitUntil(
      (async () => {
        try {
          await precacheAndVerifyAll();
          const status = await inspectActiveCache();
          port.postMessage(Object.assign({ ok: status.allVerified }, status));
        } catch (_) {
          // Preserve existing cache status accurately on failed re-preparation (M3)
          const status = await inspectActiveCache();
          port.postMessage(Object.assign({ ok: false }, status));
        }
      })()
    );
  }
});
