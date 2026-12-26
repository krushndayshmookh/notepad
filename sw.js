// Offline copy of the page. The page itself is fetched from the network first, so a new
// version is used as soon as the device is online; the cache is only the offline fallback.
// The note never passes through here: /api/ is left alone.
const CACHE = 'notepad-v3'
const SHELL = ['/', '/app.js', '/vendor/vue.min.js', '/vendor/localforage.min.js', '/vendor/purify.min.js', '/manifest.json']

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()),
  )
})

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      const names = await caches.keys()
      const old = names.filter((name) => name !== CACHE)
      await Promise.all(old.map((name) => caches.delete(name)))
      await self.clients.claim()
      // Coming from the first version of this worker, open pages are still the old page,
      // which saves without checking for newer changes. Reload them once.
      if (old.includes('pwabuilder-offline')) {
        const pages = await self.clients.matchAll({ type: 'window' })
        await Promise.all(pages.map((page) => page.navigate(page.url).catch(() => {})))
      }
    })(),
  )
})

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting()
})

self.addEventListener('fetch', (event) => {
  const request = event.request
  const url = new URL(request.url)
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return
  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE)
      const key = request.mode === 'navigate' ? '/' : request
      try {
        const response = await fetch(request)
        if (response.ok && !response.redirected) cache.put(key, response.clone())
        return response
      } catch (error) {
        const cached = await cache.match(key)
        if (cached) return cached
        throw error
      }
    })(),
  )
})
