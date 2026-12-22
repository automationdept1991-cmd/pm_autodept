// RouteWalk service worker — เปลี่ยนเลขเวอร์ชันเมื่อต้องการบังคับให้เครื่องดึงไฟล์ใหม่
const CACHE = 'routewalk-v5';
const SHELL = ['./', './index.html', './areas.json', './equipment.html', './qrcode.js', './jsQR.js', './manifest.webmanifest', './icon-192.png', './icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())
  );
});
self.addEventListener('fetch', (e) => {
  const req = e.request, url = new URL(req.url);
  // ไม่แตะคำขอไป Worker/API (ข้ามโดเมน) และคำขอที่ไม่ใช่ GET — ข้อมูลต้องสดและห้ามถูกแคช
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  // network-first: ได้ไฟล์ใหม่เสมอเมื่อมีเน็ต ถ้าออฟไลน์ใช้ของที่แคชไว้
  e.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
        return res;
      })
      .catch(() => caches.match(req).then((r) => r || caches.match('./index.html')))
  );
});
