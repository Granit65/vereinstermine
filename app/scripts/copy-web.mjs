// Kopiert die Vereinsseite (index.html, Symbole, App-Beschreibung) in den Ordner www,
// aus dem die Handy-App gebaut wird. Der Service Worker (sw.js) wird in der Store-App nicht gebraucht.
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');
const www = join(here, '..', 'www');
rmSync(www, { recursive: true, force: true });
mkdirSync(www, { recursive: true });
for (const f of ['index.html', 'manifest.webmanifest']) cpSync(join(root, f), join(www, f));
cpSync(join(root, 'icons'), join(www, 'icons'), { recursive: true });
console.log('Webseite nach app/www kopiert.');
