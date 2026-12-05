'use strict';
const cacheName = 'bynet-portal-shell-8';
const shell = ['/app/', '/app/portal.css', '/app/portal.js', '/app/qr.js', '/app/zxing.min.js', '/app/manifest.webmanifest', '/app/icon-192.png', '/app/icon-512.png', '/app/vazirmatn-regular.woff2', '/app/vazirmatn-semibold.woff2', '/app/vazirmatn-bold.woff2', '/app/vazirmatn-license.txt'];
self.addEventListener('install', event => event.waitUntil((async () => {
    const cache = await caches.open(cacheName);
    await cache.addAll(shell.map(path => new Request(path, {cache:'reload', credentials:'omit', redirect:'error'})));
    await self.skipWaiting();
})()));
self.addEventListener('activate', event => event.waitUntil((async () => {
    for (const key of await caches.keys()) if (key.startsWith('bynet-portal-shell-') && key !== cacheName) await caches.delete(key);
    await self.clients.claim();
})()));
self.addEventListener('fetch', event => {
    const req = event.request, url = new URL(req.url);
    if (req.method !== 'GET' || req.headers.has('Authorization') || url.origin !== self.location.origin ||
        url.search || !shell.includes(url.pathname)) return;
    event.respondWith((async () => {
        const cache = await caches.open(cacheName);
        return (await cache.match(url.pathname)) || fetch(req);
    })());
});
