'use strict';

// rcam PWA service worker: caches the app shell only. API and media requests
// always go to the network (never serve stale camera/auth data from cache).
const CACHE = 'rcam-shell-v3';
const SHELL = [
  '/',
  '/app.js',
  '/dashboard-account.js',
  '/playback-cases.js',
  '/canvas-editors.js',
  '/operator-ops.js',
  '/forensics-analytics.js',
  '/fleet-security.js',
  '/style.css',
  '/manifest.json',
  '/icon.svg',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  const shell = SHELL.includes(url.pathname);
  if (!shell) return;
  // Network-first for the shell so updated UI loads when online, cache offline.
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req))
  );
});
