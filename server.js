// Single-container server for the home server: serves the static PWA and /api/note,
// backed by the shared Postgres. The Vercel function in api/note.js is left as it was.
//
// The note is one row (notes.id = 1). Every write bumps notes.version; a client sends the
// version it started from and gets 409 when the note has moved on, so a stale page can
// never overwrite a newer note. Older bodies are kept in note_history (see keepHistory).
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

const HISTORY_KEEP = 50 // snapshots kept
const HISTORY_EVERY_MS = Number(process.env.HISTORY_EVERY_MS || 5 * 60 * 1000) // at most one routine snapshot per this

if (!DATABASE_URL) throw new Error('DATABASE_URL is not set')
if (process.env.NODE_ENV === 'production' && PASSWORD.length < 8) {
  throw new Error('NOTEPAD_PASSWORD must be set (8+ characters) in production')
}

const root = path.dirname(fileURLToPath(import.meta.url))
const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 3 })

// Migrations: additive only, safe to run on every start. notes.body is never touched here.
await pool.query('CREATE TABLE IF NOT EXISTS notes (id integer PRIMARY KEY, body text NOT NULL DEFAULT \'\')')
await pool.query('INSERT INTO notes (id, body) VALUES (1, \'\') ON CONFLICT (id) DO NOTHING')
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 1')
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS updated_at timestamptz')
await pool.query(`CREATE TABLE IF NOT EXISTS note_history (
  id bigserial PRIMARY KEY,
  saved_at timestamptz NOT NULL DEFAULT now(),
  version integer,
  reason text NOT NULL DEFAULT 'edit',
  body text NOT NULL
)`)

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

// Stores `body` as a snapshot unless it is empty or the same as the newest snapshot,
// then drops everything beyond the newest HISTORY_KEEP.
async function keepHistory(client, body, version, reason) {
  if (!body) return
  const { rows } = await client.query('SELECT body FROM note_history ORDER BY id DESC LIMIT 1')
  if (rows[0]?.body === body) return
  await client.query('INSERT INTO note_history (version, reason, body) VALUES ($1, $2, $3)', [version, reason, body])
  await client.query(
    'DELETE FROM note_history WHERE id NOT IN (SELECT id FROM note_history ORDER BY id DESC LIMIT $1)',
    [HISTORY_KEEP],
  )
}

// An old page saves after every pause in typing. Its copies replace each other for a while,
// unless the text shrank a lot, so that they do not push real versions out of History.
async function keepRefused(client, body) {
  const { rows } = await client.query('SELECT id, saved_at, reason, length(body) AS length FROM note_history ORDER BY id DESC LIMIT 1')
  const last = rows[0]
  const recent = last?.reason === 'refused' && Date.now() - new Date(last.saved_at).getTime() < HISTORY_EVERY_MS
  if (recent && body.length >= last.length / 2) {
    await client.query('UPDATE note_history SET body = $1 WHERE id = $2', [body, last.id])
  } else {
    await keepHistory(client, body, null, 'refused')
  }
}

// One transaction, the note row locked: check the base version, snapshot, write.
// reason, when given, forces a snapshot of the body being replaced.
async function writeNote(body, baseVersion, reason) {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const { rows } = await client.query('SELECT body, version FROM notes WHERE id = 1 FOR UPDATE')
    const current = rows[0]
    if (baseVersion !== current.version) {
      // A page from before versions existed sends no base version and ignores the refusal.
      // Its text is set aside in History, so what was typed there is not lost.
      if (baseVersion === null && body !== current.body) await keepRefused(client, body)
      await client.query('COMMIT')
      return { conflict: true, version: current.version, body: current.body }
    }
    if (body === current.body) {
      await client.query('COMMIT')
      return { version: current.version }
    }
    if (!reason && body.length < current.body.length / 2) reason = 'shrink'
    if (!reason) {
      const last = await client.query('SELECT saved_at FROM note_history ORDER BY id DESC LIMIT 1')
      if (!last.rows[0] || Date.now() - new Date(last.rows[0].saved_at).getTime() > HISTORY_EVERY_MS) reason = 'edit'
    }
    if (reason) await keepHistory(client, current.body, current.version, reason)
    const updated = await client.query(
      'UPDATE notes SET body = $1, version = version + 1, updated_at = now() WHERE id = 1 RETURNING version',
      [body],
    )
    await client.query('COMMIT')
    return { version: updated.rows[0].version }
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    throw error
  } finally {
    client.release()
  }
}

const app = express()
app.disable('x-powered-by')
app.set('trust proxy', true)
app.use(express.json({ limit: '2mb' }))

const signedIn = mountOidc(app)

const guard = (handler) => (req, res, next) => handler(req, res, next).catch(next)

app.get('/healthz', async (_req, res) => {
  try {
    await pool.query('SELECT 1')
    res.json({ ok: true })
  } catch {
    res.status(503).json({ ok: false })
  }
})

app.use('/api', (_req, res, next) => {
  res.set('Cache-Control', 'no-store')
  next()
})

app.get('/api/note', requirePassword, guard(async (_req, res) => {
  const { rows } = await pool.query('SELECT body, version, updated_at FROM notes WHERE id = 1')
  res.json({ body: rows[0]?.body ?? '', version: rows[0]?.version ?? 1, updatedAt: rows[0]?.updated_at ?? null })
}))

// { body, baseVersion, keep? } -> { success, version } or 409 { error, version, body }.
// Without a baseVersion the answer is always 409.
// keep: 'replaced' | 'restore' forces a snapshot of the body being replaced.
app.post('/api/note', requirePassword, guard(async (req, res) => {
  const body = req.body?.body
  if (typeof body !== 'string') return res.status(400).json({ error: 'body must be a string' })
  const given = req.body?.baseVersion
  if (given !== undefined && given !== null && !Number.isInteger(given)) return res.status(400).json({ error: 'baseVersion must be an integer' })
  const keep = ['replaced', 'restore'].includes(req.body?.keep) ? req.body.keep : null
  const result = await writeNote(body, given ?? null, keep)
  if (result.conflict) return res.status(409).json({ error: 'conflict', version: result.version, body: result.body })
  res.json({ success: true, version: result.version })
}))

app.get('/api/note/history', requirePassword, guard(async (_req, res) => {
  const { rows } = await pool.query(
    'SELECT id, saved_at, reason, length(body) AS length FROM note_history ORDER BY id DESC LIMIT $1',
    [HISTORY_KEEP],
  )
  res.json({ versions: rows.map((row) => ({ id: Number(row.id), savedAt: row.saved_at, reason: row.reason, length: row.length })) })
}))

app.get('/api/note/history/:id', requirePassword, guard(async (req, res) => {
  if (!/^\d{1,15}$/.test(req.params.id)) return res.status(404).json({ error: 'not found' })
  const { rows } = await pool.query('SELECT id, saved_at, reason, body FROM note_history WHERE id = $1', [req.params.id])
  if (!rows[0]) return res.status(404).json({ error: 'not found' })
  res.json({ id: Number(rows[0].id), savedAt: rows[0].saved_at, reason: rows[0].reason, body: rows[0].body })
}))

// Keeps a copy that the page is about to drop (the losing side of a conflict).
app.post('/api/note/history', requirePassword, guard(async (req, res) => {
  const body = req.body?.body
  if (typeof body !== 'string') return res.status(400).json({ error: 'body must be a string' })
  const client = await pool.connect()
  try {
    await keepHistory(client, body, null, 'discarded')
  } finally {
    client.release()
  }
  res.json({ success: true })
}))

app.use('/api', (_req, res) => res.status(404).json({ error: 'not found' }))

// The note is HTML written by hand and by paste. The page cleans it before showing it;
// this policy is the second lock: no inline script, no event handlers, no plugins, no frames.
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-eval'", // 'unsafe-eval' is for Vue's template compiler only
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' https: data: blob:",
  "media-src 'self' https: data: blob:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ')

function page(_req, res) {
  res.set({
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-cache',
  }).sendFile(path.join(root, 'index.html'))
}

app.get('/sw.js', (_req, res) => {
  res.set('Cache-Control', 'private, no-cache').sendFile(path.join(root, 'sw.js'))
})
app.get(['/', '/index.html'], page)
// private: otherwise Cloudflare lets browsers keep the script for 4 hours, out of step with the page
app.get('/app.js', (_req, res) => res.set('Cache-Control', 'private, no-cache').sendFile(path.join(root, 'app.js')))
app.get('/manifest.json', (_req, res) => res.sendFile(path.join(root, 'manifest.json')))
app.use('/vendor', express.static(path.join(root, 'vendor'), { maxAge: '30d', immutable: true }))
app.use('/icons', express.static(path.join(root, 'icons')))

app.use((err, _req, res, _next) => {
  console.error(err)
  res.status(500).json({ error: 'server error' })
})

app.listen(PORT, HOST, () => console.log(`notepad listening on ${HOST}:${PORT}`))
