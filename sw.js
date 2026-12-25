/* CyberWatch service worker — offline-first dashboard with fresh threat data */
var CACHE_NAME = 'cyberwatch-cache-v1';
var STATIC_ASSETS = [
  './',
  './index.html',
  './manifest.json',
  './assets/css/styles.css',
  './assets/js/app.js',
  './assets/icons/icon.svg',
  './assets/icons/icon-192.png',
  './assets/icons/icon-512.png'
];
var DATA_ASSETS = ['./data/threats-data.js', './data/threats.json'];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(function (cache) { return cache.addAll(STATIC_ASSETS.concat(DATA_ASSETS)); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.filter(function (key) { return key !== CACHE_NAME; })
          .map(function (key) { return caches.delete(key); }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

function cacheResponse(request, response) {
  if (response && response.ok) {
    var copy = response.clone();
    caches.open(CACHE_NAME).then(function (cache) { cache.put(request, copy); });
  }
  return response;
}

self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // ntfy.sh & external links use the network

  // Page navigations: network first, cached shell when offline.
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).then(function (res) { return cacheResponse('./index.html', res); })
        .catch(function () { return caches.match('./index.html'); })
    );
    return;
  }

  // Threat data: network first so online users see the latest scan, cached snapshot offline.
  if (DATA_ASSETS.indexOf('./' + url.pathname.replace(/^\//, '')) !== -1 ||
      url.pathname.indexOf('/data/threats') !== -1) {
    event.respondWith(
      fetch(req).then(function (res) { return cacheResponse(req, res); })
        .catch(function () { return caches.match(req); })
    );
    return;
  }

  // App shell assets: cache first with background refresh.
  event.respondWith(
    caches.match(req).then(function (cached) {
      var network = fetch(req).then(function (res) { return cacheResponse(req, res); })
        .catch(function () { return cached; });
      return cached || network;
    })
  );
});
