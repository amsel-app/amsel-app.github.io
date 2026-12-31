// SPDX-License-Identifier: GPL-3.0-or-later
// Two tasks. It shows who calls when a notification comes, and opens the encrypted link in it for
// the page; what is in there describes core/src/ring.rs. And it keeps the guest page, so that the
// app on the home screen starts without network. The network comes first: an old page would not
// understand the link of a newer program.
'use strict';

const CACHE = 'amsel';
const FILES = ['./', 'manifest.webmanifest']; // Icons are kept by the phone itself.
// Kept if they are there: a page of one's own without them still works, in the font of the system.
const FONTS = ['atkinson-400.woff', 'atkinson-700.woff'];
const PATHS = new Map([...FILES, ...FONTS].map(file => [new URL(file, registration.scope).pathname, file]));
PATHS.set(new URL('index.html', registration.scope).pathname, './');
// With a copy at hand a silent network is not waited for any longer than this.
const PATIENCE = 3000;

addEventListener('install', event => {
  // What the browser has just loaded is not fetched a second time.
  const request = file => new Request(file, { cache: 'force-cache' });
  event.waitUntil(caches.open(CACHE).then(async cache => {
    await cache.addAll(FILES.map(request));
    await Promise.allSettled(FONTS.map(file => cache.add(request(file))));
  }).then(() => skipWaiting()));
});
addEventListener('activate', event => event.waitUntil(clients.claim()));

addEventListener('fetch', event => {
  const { origin, pathname } = new URL(event.request.url);
  const file = PATHS.get(pathname);
  if (event.request.method === 'GET' && origin === location.origin && file) event.respondWith(answer(event, file));
});

async function answer(event, file) {
  const cache = await caches.open(CACHE);
  const kept = await cache.match(file);
  const patience = new AbortController();
  const timer = kept && setTimeout(() => patience.abort(), PATIENCE);
  try {
    const fresh = await fetch(event.request, { signal: patience.signal });
    if (!fresh.ok) return kept ?? fresh;
    event.waitUntil(cache.put(file, fresh.clone()));
    return fresh;
  } catch (error) {
    if (kept) return kept;
    throw error;
  } finally {
    clearTimeout(timer); // Only the answer is timed, not its body.
  }
}

const RING = 'ring=';
// More lost notifications than this in a row, and the contact has to be added again.
const SKIP_MAX = 1000;
const INCOMING = (navigator.language ?? '').startsWith('de')
  ? 'Eingehender Anruf. Tippe, um ihn zu öffnen.' : 'Incoming call. Tap to open it.';

// Runs `work` with the contacts in one transaction and gives what its last request found.
function contacts(mode, work) {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open('amsel', 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore('contacts', { keyPath: 'contact' });
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const database = opening.result, change = database.transaction('contacts', mode);
      let result;
      work(change.objectStore('contacts'), value => { result = value; });
      change.oncomplete = () => { database.close(); resolve(result); };
      change.onabort = () => { database.close(); reject(change.error); };
    };
  });
}

async function derive(secret, label, size = 32) {
  const key = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(),
    info: new TextEncoder().encode(`amsel ring 1 ${label}`) }, key, size * 8));
}

// Name of the caller, time of the call in seconds since 1970 and the link in a message. Nothing is
// stored yet: `next` is what the contact holds once the message counts as opened.
const bytes = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const url = data => btoa(String.fromCharCode(...data)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// The link by which a contact is called, with the addresses it calls from now: they change, the first 65 bytes
// with the version, the secret and the fingerprint stay. Whatever follows the addresses is for that call only.
// So is a call on another port, beside one which waits already: the first address names the port of the contacts.
function moved(kept, call) {
  if (!kept) return kept;
  const [own, sent] = [bytes(kept), bytes(call)], ports = [];
  const step = (b, at) => ({ 4: 7, 6: 19 })[b[at]];
  const port = (b, at) => b[at + step(b, at) - 2] << 8 | b[at + step(b, at) - 1];
  let end = 65;
  for (; step(sent, end); end += step(sent, end)) ports.push(port(sent, end));
  if (own[0] !== sent[0] || end > sent.length || !ports.includes(port(own, 65))) return kept;
  return url([...own.slice(0, 65), ...sent.slice(65, end)]);
}

async function read(ring) {
  const b = bytes(ring);
  if (b.length < 45 || b[0] !== 1) throw new Error('unreadable');
  const id = Array.from(b.slice(1, 9), x => x.toString(16).padStart(2, '0')).join('');
  const contact = await contacts('readonly', (store, found) => {
    const request = store.get(id);
    request.onsuccess = () => found(request.result);
  });
  const number = new DataView(b.buffer).getUint32(9);
  if (!contact || number < contact.number || number - contact.number > SKIP_MAX) throw new Error('unreadable');
  let { chain } = contact;
  for (let n = contact.number; n < number; n++) chain = await derive(chain, 'next');
  const key = await crypto.subtle.importKey('raw', await derive(chain, 'message'), 'AES-GCM', false, ['decrypt']);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b.slice(13, 25), additionalData: b.slice(0, 13) }, key, b.slice(25)));
  const link = url(plain.slice(4));
  return { name: contact.name, time: new DataView(plain.buffer).getUint32(0), link,
    next: { contact: id, chain: await derive(chain, 'next'), number: number + 1 } };
}

// Opens a message once. From then on neither it nor an older one can be opened.
async function open(ring) {
  const { next, ...call } = await read(ring);
  const first = await contacts('readwrite', (store, found) => {
    const request = store.get(next.contact);
    request.onsuccess = () => {
      const contact = request.result;
      if (!contact || contact.number >= next.number) return;
      store.put({ ...contact, ...next, link: moved(contact.link, call.link), last: { time: call.time, incoming: true } });
      found(true);
    };
  });
  if (!first) throw new Error('unreadable');
  return call;
}

// The page asks for the call in the notification it was opened with.
addEventListener('message', event => {
  if (typeof event.data?.ring !== 'string') return;
  event.waitUntil(open(event.data.ring).catch(() => null).then(call => event.ports[0].postMessage(call)));
});

// Safari shows the message by itself if this fails; other browsers need a notification from here.
addEventListener('push', event => event.waitUntil((async () => {
  let told = {}, ring = '';
  try {
    // Safari hands over the notification it has read, the others the message.
    told = event.notification ?? event.data.json().notification;
    const fragment = new URL(told.navigate).hash.slice(1);
    if (fragment.startsWith(RING)) ring = fragment.slice(RING.length);
  } catch {}
  let name;
  try {
    let next, time, link;
    ({ name, next, time, link } = await read(ring));
    // The list shows a call which nobody took, too.
    await contacts('readwrite', store => {
      const request = store.get(next.contact);
      request.onsuccess = () => {
        const contact = request.result;
        if (contact) store.put({ ...contact, link: moved(contact.link, link), last: { time, incoming: true } });
      };
    });
  } catch {}
  const address = registration.scope + (ring && `#${RING}${ring}`);
  await registration.showNotification(name ?? 'Amsel', { body: INCOMING, tag: 'call', renotify: true,
    icon: 'icon-192.png', navigate: address, data: address });
})()));

addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil(show(event.notification.data));
});

// In the open app if there is one: a running call goes on, the page offers the new one after it.
async function show(address) {
  const [client] = await clients.matchAll({ type: 'window' });
  const fragment = new URL(address).hash;
  if (!client) return clients.openWindow(address);
  client.postMessage({ fragment });
  return client.focus();
}
