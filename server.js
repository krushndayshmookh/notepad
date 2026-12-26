// Single-container server for the home server: serves the static PWA and /api/note,
// backed by the shared Postgres. The Vercel function in api/note.js is left as it was.
//
// Each note is one row of notes. It is personal (only its owner can open it) or shared
// (everyone who can open the notepad can read and edit it). Only the owner can share, unshare
// or delete it. A person is the user id from the central login; the notepad password stands
// for the owner of the notepad, NOTEPAD_OWNER_ID.
//
// Every write bumps notes.version; a client sends the
// version it started from and gets 409 when the note has moved on, so a stale page can
// never overwrite a newer note. Older bodies are kept in note_history (see keepHistory).
// Deleted notes stay in the table with deleted_at set.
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
const OWNER_ID = process.env.NOTEPAD_OWNER_ID || 'owner'

const HISTORY_KEEP = 50 // snapshots kept per note
const HISTORY_EVERY_MS = Number(process.env.HISTORY_EVERY_MS || 5 * 60 * 1000) // at most one routine snapshot per this

if (!DATABASE_URL) throw new Error('DATABASE_URL is not set')
if (process.env.NODE_ENV === 'production' && PASSWORD.length < 8) {
  throw new Error('NOTEPAD_PASSWORD must be set (8+ characters) in production')
}

const root = path.dirname(fileURLToPath(import.meta.url))
const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 3 })

// Migrations: additive only, safe to run on every start. notes.body is never touched here.
await pool.query('CREATE TABLE IF NOT EXISTS notes (id integer PRIMARY KEY, body text NOT NULL DEFAULT \'\')')
await pool.query("INSERT INTO notes (id, body) SELECT 1, '' WHERE NOT EXISTS (SELECT 1 FROM notes)")
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 1')
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS updated_at timestamptz')
await pool.query(`CREATE TABLE IF NOT EXISTS note_history (
  id bigserial PRIMARY KEY,
  saved_at timestamptz NOT NULL DEFAULT now(),
  version integer,
  reason text NOT NULL DEFAULT 'edit',
  body text NOT NULL
)`)
// Several notes: the first one, from when there was only one, belongs to the notepad's owner.
await pool.query(`CREATE TABLE IF NOT EXISTS people (id text PRIMARY KEY, name text)`)
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS owner_id text')
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS shared_at timestamptz') // null: personal
await pool.query('ALTER TABLE notes ADD COLUMN IF NOT EXISTS deleted_at timestamptz')
await pool.query('UPDATE notes SET owner_id = $1 WHERE owner_id IS NULL', [OWNER_ID])
await pool.query('CREATE SEQUENCE IF NOT EXISTS notes_id_seq OWNED BY notes.id')
await pool.query("SELECT setval('notes_id_seq', GREATEST((SELECT max(id) FROM notes), (SELECT last_value FROM notes_id_seq)))")
await pool.query("ALTER TABLE notes ALTER COLUMN id SET DEFAULT nextval('notes_id_seq')")
await pool.query('ALTER TABLE note_history ADD COLUMN IF NOT EXISTS note_id integer NOT NULL DEFAULT 1')
await pool.query('CREATE INDEX IF NOT EXISTS note_history_note ON note_history (note_id, id DESC)')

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

// Sets req.person to { id, name }.
function requirePerson(req, res, next) {
  const user = signedIn(req) // central login, see oidc.js
  if (user) {
    req.person = { id: user.id, name: user.name || user.username }
    return next()
  }
  req.person = { id: OWNER_ID, name: null }
  if (!PASSWORD) return next()
  if (blocked(req)) return res.status(429).json({ error: 'too many attempts' })
  const given = req.get('x-notepad-password') || ''
  if (given && sameString(given, PASSWORD)) return next()
  if (given) recordFailure(req)
  return res.status(401).json({ error: 'password required' })
}

// In every query on a note: $2 is the person asking.
const CAN_OPEN = 'deleted_at IS NULL AND (owner_id = $2 OR shared_at IS NOT NULL)'

// The first line of text, as the note's name.
function titleOf(html) {
  const entities = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", nbsp: ' ' }
  const text = html
    .replace(/<(br|hr|\/?(div|p|li|ul|ol|h[1-6]|tr|td|th|pre|blockquote))\b[^>]*>/gi, '\n')
    .replace(/<[^>]*(>|$)/g, '')
    .replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (_all, name) => entities[name])
  return (text.split('\n').map((line) => line.trim()).find(Boolean) || '').slice(0, 80)
}

// Stores `body` as a snapshot unless it is empty or the same as the newest snapshot,
// then drops everything beyond the newest HISTORY_KEEP.
async function keepHistory(client, noteId, body, version, reason) {
  if (!body) return
  const { rows } = await client.query('SELECT body FROM note_history WHERE note_id = $1 ORDER BY id DESC LIMIT 1', [noteId])
  if (rows[0]?.body === body) return
  await client.query('INSERT INTO note_history (note_id, version, reason, body) VALUES ($1, $2, $3, $4)', [noteId, version, reason, body])
  await client.query(
    'DELETE FROM note_history WHERE note_id = $1 AND id NOT IN (SELECT id FROM note_history WHERE note_id = $1 ORDER BY id DESC LIMIT $2)',
    [noteId, HISTORY_KEEP],
  )
}

// An old page saves after every pause in typing. Its copies replace each other for a while,
// unless the text shrank a lot, so that they do not push real versions out of History.
async function keepRefused(client, noteId, body) {
  const { rows } = await client.query('SELECT id, saved_at, reason, length(body) AS length FROM note_history WHERE note_id = $1 ORDER BY id DESC LIMIT 1', [noteId])
  const last = rows[0]
  const recent = last?.reason === 'refused' && Date.now() - new Date(last.saved_at).getTime() < HISTORY_EVERY_MS
  if (recent && body.length >= last.length / 2) {
    await client.query('UPDATE note_history SET body = $1 WHERE id = $2', [body, last.id])
  } else {
    await keepHistory(client, noteId, body, null, 'refused')
  }
}

// One transaction, the note row locked: check the base version, snapshot, write.
// reason, when given, forces a snapshot of the body being replaced.
async function writeNote(noteId, personId, body, baseVersion, reason) {
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const { rows } = await client.query(`SELECT body, version FROM notes WHERE id = $1 AND ${CAN_OPEN} FOR UPDATE`, [noteId, personId])
    const current = rows[0]
    if (!current) {
      await client.query('ROLLBACK')
      return { missing: true }
    }
    if (baseVersion !== current.version) {
      // A page from before versions existed sends no base version and ignores the refusal.
      // Its text is set aside in History, so what was typed there is not lost.
      if (baseVersion === null && body !== current.body) await keepRefused(client, noteId, body)
      await client.query('COMMIT')
      return { conflict: true, version: current.version, body: current.body }
    }
    if (body === current.body) {
      await client.query('COMMIT')
      return { version: current.version }
    }
    if (!reason && body.length < current.body.length / 2) reason = 'shrink'
    if (!reason) {
      const last = await client.query('SELECT saved_at FROM note_history WHERE note_id = $1 ORDER BY id DESC LIMIT 1', [noteId])
      if (!last.rows[0] || Date.now() - new Date(last.rows[0].saved_at).getTime() > HISTORY_EVERY_MS) reason = 'edit'
    }
    if (reason) await keepHistory(client, noteId, current.body, current.version, reason)
    const updated = await client.query(
      'UPDATE notes SET body = $1, version = version + 1, updated_at = now() WHERE id = $2 RETURNING version',
      [body, noteId],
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

// Every note this person can open. Someone without a note of their own gets an empty one.
app.get('/api/notes', requirePerson, guard(async (req, res) => {
  const { id, name } = req.person
  await pool.query(
    'INSERT INTO people (id, name) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET name = COALESCE($2, people.name)',
    [id, name],
  )
  const client = await pool.connect()
  let rows
  try {
    await client.query('BEGIN')
    await client.query('SELECT 1 FROM people WHERE id = $1 FOR UPDATE', [id]) // two pages opening at once make one note
    await client.query(
      `INSERT INTO notes (owner_id, updated_at) SELECT $1, now()
       WHERE NOT EXISTS (SELECT 1 FROM notes WHERE owner_id = $1 AND shared_at IS NULL AND deleted_at IS NULL)`,
      [id],
    )
    ;({ rows } = await client.query(
      `SELECT n.id, left(n.body, 4000) AS start, n.updated_at, n.shared_at, n.owner_id, p.name AS owner
       FROM notes n LEFT JOIN people p ON p.id = n.owner_id
       WHERE n.deleted_at IS NULL AND (n.owner_id = $1 OR n.shared_at IS NOT NULL)
       ORDER BY n.updated_at DESC NULLS LAST, n.id`,
      [id],
    ))
    await client.query('COMMIT')
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {})
    throw error
  } finally {
    client.release()
  }
  res.json({
    person: { id, name },
    notes: rows.map((row) => ({
      id: row.id,
      title: titleOf(row.start),
      updatedAt: row.updated_at,
      shared: !!row.shared_at,
      mine: row.owner_id === id,
      owner: row.owner,
    })),
  })
}))

app.post('/api/notes', requirePerson, guard(async (req, res) => {
  const { rows } = await pool.query(
    'INSERT INTO notes (owner_id, shared_at, updated_at) VALUES ($1, CASE WHEN $2 THEN now() END, now()) RETURNING id',
    [req.person.id, req.body?.shared === true],
  )
  res.status(201).json({ id: rows[0].id })
}))

// One note. /api/note is the address from when there was one note; pages opened before the
// change still use it.
const note = express.Router({ mergeParams: true })
app.use('/api/notes/:noteId', requirePerson, note)
app.use('/api/note', requirePerson, note)
const gone = (res) => res.status(404).json({ error: 'no such note' })

note.use((req, res, next) => {
  const id = req.params.noteId ?? '1'
  if (!/^\d{1,9}$/.test(id)) return gone(res)
  req.noteId = Number(id)
  next()
})

async function findNote(req) {
  const { rows } = await pool.query(
    `SELECT body, version, updated_at, shared_at, owner_id FROM notes WHERE id = $1 AND ${CAN_OPEN}`,
    [req.noteId, req.person.id],
  )
  return rows[0]
}

// ?since=<version> answers 204 when the note is still at that version.
note.get('/', guard(async (req, res) => {
  const found = await findNote(req)
  if (!found) return gone(res)
  if (req.query.since === String(found.version)) return res.status(204).end()
  res.json({
    body: found.body,
    version: found.version,
    updatedAt: found.updated_at,
    shared: !!found.shared_at,
    mine: found.owner_id === req.person.id,
  })
}))

// { body, baseVersion, keep? } -> { success, version } or 409 { error, version, body }.
// Without a baseVersion the answer is always 409.
// keep: 'replaced' | 'restore' forces a snapshot of the body being replaced.
note.post('/', guard(async (req, res) => {
  const body = req.body?.body
  if (typeof body !== 'string') return res.status(400).json({ error: 'body must be a string' })
  const given = req.body?.baseVersion
  if (given !== undefined && given !== null && !Number.isInteger(given)) return res.status(400).json({ error: 'baseVersion must be an integer' })
  const keep = ['replaced', 'restore'].includes(req.body?.keep) ? req.body.keep : null
  const result = await writeNote(req.noteId, req.person.id, body, given ?? null, keep)
  if (result.missing) return gone(res)
  if (result.conflict) return res.status(409).json({ error: 'conflict', version: result.version, body: result.body })
  res.json({ success: true, version: result.version })
}))

note.patch('/', guard(async (req, res) => {
  if (typeof req.body?.shared !== 'boolean') return res.status(400).json({ error: 'shared must be true or false' })
  const { rowCount } = await pool.query(
    `UPDATE notes SET shared_at = CASE WHEN $3 THEN COALESCE(shared_at, now()) END
     WHERE id = $1 AND owner_id = $2 AND deleted_at IS NULL`,
    [req.noteId, req.person.id, req.body.shared],
  )
  if (!rowCount) return gone(res)
  res.json({ success: true })
}))

note.delete('/', guard(async (req, res) => {
  const { rowCount } = await pool.query(
    'UPDATE notes SET deleted_at = now() WHERE id = $1 AND owner_id = $2 AND deleted_at IS NULL',
    [req.noteId, req.person.id],
  )
  if (!rowCount) return gone(res)
  res.json({ success: true })
}))

// Others see the history of a shared note only from when it was shared: what it said before
// that was personal.
const historyFrom = (found, req) => (found.owner_id === req.person.id ? new Date(0) : found.shared_at)

note.get('/history', guard(async (req, res) => {
  const found = await findNote(req)
  if (!found) return gone(res)
  const { rows } = await pool.query(
    `SELECT id, saved_at, reason, length(body) AS length FROM note_history
     WHERE note_id = $1 AND saved_at >= $2 ORDER BY id DESC LIMIT $3`,
    [req.noteId, historyFrom(found, req), HISTORY_KEEP],
  )
  res.json({ versions: rows.map((row) => ({ id: Number(row.id), savedAt: row.saved_at, reason: row.reason, length: row.length })) })
}))

note.get('/history/:id', guard(async (req, res) => {
  const found = await findNote(req)
  if (!found || !/^\d{1,15}$/.test(req.params.id)) return gone(res)
  const { rows } = await pool.query(
    'SELECT id, saved_at, reason, body FROM note_history WHERE id = $1 AND note_id = $2 AND saved_at >= $3',
    [req.params.id, req.noteId, historyFrom(found, req)],
  )
  if (!rows[0]) return gone(res)
  res.json({ id: Number(rows[0].id), savedAt: rows[0].saved_at, reason: rows[0].reason, body: rows[0].body })
}))

// Keeps a copy that the page is about to drop (the losing side of a conflict).
note.post('/history', guard(async (req, res) => {
  const body = req.body?.body
  if (typeof body !== 'string') return res.status(400).json({ error: 'body must be a string' })
  if (!(await findNote(req))) return gone(res)
  const client = await pool.connect()
  try {
    await keepHistory(client, req.noteId, body, null, 'discarded')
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
app.get(['/', '/index.html', '/n/:id'], page)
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
