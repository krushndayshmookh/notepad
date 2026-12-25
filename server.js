// Single-container server for the home server: serves the static PWA and /api/note,
// backed by the shared Postgres. The Vercel function in api/note.js is left as it was.
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import express from 'express'
import pg from 'pg'
import { mountOidc } from './oidc.js'

const PORT = Number(process.env.PORT || 3000)
const HOST = process.env.HOST || '0.0.0.0'
const PASSWORD = process.env.NOTEPAD_PASSWORD || ''
const DATABASE_URL = process.env.DATABASE_URL

if (!DATABASE_URL) throw new Error('DATABASE_URL is not set')
if (process.env.NODE_ENV === 'production' && PASSWORD.length < 8) {
  throw new Error('NOTEPAD_PASSWORD must be set (8+ characters) in production')
}

const root = path.dirname(fileURLToPath(import.meta.url))
const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 3 })

await pool.query('CREATE TABLE IF NOT EXISTS notes (id integer PRIMARY KEY, body text NOT NULL DEFAULT \'\')')
await pool.query('INSERT INTO notes (id, body) VALUES (1, \'\') ON CONFLICT (id) DO NOTHING')

function sameString(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest()
  const y = crypto.createHash('sha256').update(String(b)).digest()
  return crypto.timingSafeEqual(x, y)
}

// Small in-memory limiter for wrong passwords: 10 per 15 minutes per client.
const failures = new Map()
function clientOf(req) {
  return req.headers['cf-connecting-ip'] || req.ip
}
function blocked(req) {
  const entry = failures.get(clientOf(req))
  return entry && entry.until > Date.now() && entry.count >= 10
}
function recordFailure(req) {
  const key = clientOf(req)
  const now = Date.now()
  const entry = failures.get(key)
  if (!entry || entry.until < now) failures.set(key, { count: 1, until: now + 15 * 60 * 1000 })
  else entry.count += 1
  if (failures.size > 5000) failures.clear()
}

function requirePassword(req, res, next) {
  if (signedIn(req)) return next() // central login, see oidc.js
  if (!PASSWORD) return next()
  if (blocked(req)) return res.status(429).json({ error: 'too many attempts' })
  const given = req.get('x-notepad-password') || ''
  if (given && sameString(given, PASSWORD)) return next()
  if (given) recordFailure(req)
  return res.status(401).json({ error: 'password required' })
}

const app = express()
app.disable('x-powered-by')
app.set('trust proxy', true)
app.use(express.json({ limit: '2mb' }))

const signedIn = mountOidc(app)

app.get('/healthz', async (_req, res) => {
  try {
    await pool.query('SELECT 1')
    res.json({ ok: true })
  } catch {
    res.status(503).json({ ok: false })
  }
})

app.get('/api/note', requirePassword, async (_req, res) => {
  const { rows } = await pool.query('SELECT body FROM notes WHERE id = 1')
  res.set('Cache-Control', 'no-store').json({ body: rows[0]?.body ?? '' })
})

app.post('/api/note', requirePassword, async (req, res) => {
  const body = req.body?.body
  if (typeof body !== 'string') return res.status(400).json({ error: 'body must be a string' })
  await pool.query('UPDATE notes SET body = $1 WHERE id = 1', [body])
  res.json({ success: true })
})

app.get('/sw.js', (_req, res) => {
  res.set('Cache-Control', 'public, max-age=0, must-revalidate').sendFile(path.join(root, 'sw.js'))
})
app.get(['/', '/index.html'], (_req, res) => res.sendFile(path.join(root, 'index.html')))
app.get('/manifest.json', (_req, res) => res.sendFile(path.join(root, 'manifest.json')))
app.use('/icons', express.static(path.join(root, 'icons')))

app.use((err, _req, res, _next) => {
  console.error(err)
  res.status(500).json({ error: 'server error' })
})

app.listen(PORT, HOST, () => console.log(`notepad listening on ${HOST}:${PORT}`))
