/* Hilfsprogramm (Service Worker) für die installierbare Vereinstermine-App.
   - Die Seite selbst wird immer zuerst frisch aus dem Internet geholt, damit neue Versionen sofort ankommen.
     Nur wenn das nicht klappt (kein Netz oder sehr langsam), wird die zuletzt gespeicherte Seite gezeigt.
   - Symbole und App-Beschreibung werden auf dem Gerät gespeichert und im Hintergrund aufgefrischt.
   - Daten aus der Datenbank (Supabase) und andere fremde Adressen werden hier NICHT gespeichert.
   Bei größeren Änderungen an dieser Datei die Versionsnummer erhöhen, dann wird der alte Speicher gelöscht. */
const VERSION = '1';
const CACHE = 'vereinstermine-v' + VERSION;
const SHELL = './';
const FILES = ['./', 'manifest.webmanifest', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/apple-touch-icon.png', 'icons/favicon.png'];
const WAIT_MS = 4000;

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES.map(f => new Request(f, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k.startsWith('vereinstermine-') && k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return; // Datenbank, Schriften usw.: normal übers Internet

  if (req.mode === 'navigate') {
    e.respondWith(pageFirstFromNetwork(e));
    return;
  }
  e.respondWith(caches.open(CACHE).then(async c => {
    const hit = await c.match(req, { ignoreSearch: true });
    const fresh = fetch(req).then(r => { if (r.ok) c.put(req, r.clone()); return r; });
    if (hit) { e.waitUntil(fresh.catch(() => {})); return hit; }
    return fresh;
  }));
});

async function pageFirstFromNetwork(e) {
  const c = await caches.open(CACHE);
  const net = fetch(e.request.url, { cache: 'no-cache', credentials: 'same-origin' }).then(r => {
    if (r.ok && r.type === 'basic') c.put(SHELL, r.clone());
    return r;
  });
  e.waitUntil(net.catch(() => {}));
  let timer;
  const slow = new Promise(res => { timer = setTimeout(res, WAIT_MS); });
  try {
    const r = await Promise.race([net, slow.then(() => null)]);
    if (r) return r;
    const saved = await c.match(SHELL);
    return saved || await net;
  } catch {
    const saved = await c.match(SHELL);
    if (saved) return saved;
    throw new Error('offline');
  } finally { clearTimeout(timer); }
}
