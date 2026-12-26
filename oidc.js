// Sign-in through the central login server (Pocket ID, OpenID Connect) for an Express app.
// Self-contained so that other apps can copy it: mountOidc(app) adds the routes below and
// returns signedIn(req), which gives the user or null.
//
//   GET  /api/auth/login     go to the login server and come back to ?next=/path
//   GET  /api/auth/callback  the redirect address registered at the login server
//   POST /api/auth/logout    sign out of this app
//   GET  /api/auth/me        { enabled, user }
//
// Who may use the app is decided at the login server (the app's allowed groups).
// Settings: APP_URL, OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, SESSION_SECRET.
// With none of them set, sign-in is off and signedIn() is always null.
import crypto from 'node:crypto'
import * as oidc from 'openid-client'

const DAY = 24 * 60 * 60
const SESSION_SECONDS = 7 * DAY // afterwards the login server signs the user in again silently
const LOGIN_SECONDS = 10 * 60

export function mountOidc(app, env = process.env) {
  const names = ['APP_URL', 'OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'SESSION_SECRET']
  const missing = names.filter((name) => !env[name])
  if (missing.length === names.length) {
    app.get('/api/auth/me', (_req, res) => res.json({ enabled: false, user: null }))
    return () => null
  }
  if (missing.length) throw new Error(`sign-in needs ${missing.join(', ')}`)
  if (env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET must be 32+ characters')

  const base = new URL(env.APP_URL)
  const secure = base.protocol === 'https:'
  const cookieName = (name) => (secure ? `__Host-${name}` : name)
  const callback = new URL('/api/auth/callback', base).href

  // Values are signed, not encrypted. `kind` keeps a login cookie from passing as a session.
  const mac = (kind, body) =>
    crypto.createHmac('sha256', env.SESSION_SECRET).update(`${kind}.${body}`).digest()
  function seal(kind, value, seconds) {
    const body = Buffer.from(JSON.stringify({ ...value, exp: Math.floor(Date.now() / 1000) + seconds }))
      .toString('base64url')
    return `${body}.${mac(kind, body).toString('base64url')}`
  }
  function open(kind, text) {
    const [body, signature] = String(text || '').split('.')
    if (!body || !signature) return null
    const given = Buffer.from(signature, 'base64url')
    const expected = mac(kind, body)
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null
    const value = JSON.parse(Buffer.from(body, 'base64url').toString())
    return value.exp > Date.now() / 1000 ? value : null
  }

  function readCookie(req, name) {
    for (const part of (req.headers.cookie || '').split(';')) {
      const at = part.indexOf('=')
      if (part.slice(0, at).trim() === cookieName(name)) return part.slice(at + 1).trim()
    }
    return null
  }
  const cookieOptions = { httpOnly: true, secure, sameSite: 'lax', path: '/' }
  const setCookie = (res, name, value, seconds) =>
    res.cookie(cookieName(name), value, { ...cookieOptions, maxAge: seconds * 1000 })
  const dropCookie = (res, name) => res.clearCookie(cookieName(name), cookieOptions)

  // Looked up on first use, so the app starts and its other sign-in works while the
  // login server is down. A failed lookup is retried on the next request.
  let discovery
  function provider() {
    discovery ??= oidc
      .discovery(new URL(env.OIDC_ISSUER), env.OIDC_CLIENT_ID, env.OIDC_CLIENT_SECRET)
      .catch((err) => {
        discovery = undefined
        throw err
      })
    return discovery
  }

  // Only paths on this app, so ?next= cannot send people elsewhere.
  function safeNext(value) {
    try {
      const url = new URL(String(value || '/'), base)
      if (url.origin === base.origin && !/^\/(\/|api\/)/.test(url.pathname)) return url.pathname + url.search
    } catch {}
    return '/'
  }

  const signedIn = (req) => open('session', readCookie(req, 'session'))?.user ?? null

  app.get('/api/auth/login', async (req, res) => {
    res.set('Cache-Control', 'no-store')
    try {
      const config = await provider()
      const verifier = oidc.randomPKCECodeVerifier()
      const state = oidc.randomState()
      const nonce = oidc.randomNonce()
      const url = oidc.buildAuthorizationUrl(config, {
        redirect_uri: callback,
        scope: 'openid profile',
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: 'S256',
        state,
        nonce,
      })
      setCookie(res, 'login', seal('login', { verifier, state, nonce, next: safeNext(req.query.next) }, LOGIN_SECONDS), LOGIN_SECONDS)
      res.redirect(url.href)
    } catch (err) {
      console.error('sign-in: cannot reach the login server:', err.message)
      res.redirect('/?signin=unavailable')
    }
  })

  app.get('/api/auth/callback', async (req, res) => {
    res.set('Cache-Control', 'no-store')
    const login = open('login', readCookie(req, 'login'))
    dropCookie(res, 'login')
    if (!login) return res.redirect('/?signin=expired')
    try {
      const tokens = await oidc.authorizationCodeGrant(await provider(), new URL(req.originalUrl, base), {
        pkceCodeVerifier: login.verifier,
        expectedState: login.state,
        expectedNonce: login.nonce,
        idTokenExpected: true,
      })
      const claims = tokens.claims()
      const user = {
        id: claims.sub,
        username: claims.preferred_username ?? null,
        name: claims.name ?? claims.preferred_username ?? null,
      }
      setCookie(res, 'session', seal('session', { user }, SESSION_SECONDS), SESSION_SECONDS)
      res.redirect(login.next)
    } catch (err) {
      console.error('sign-in failed:', err.error || err.code || err.message)
      res.redirect(err.error === 'access_denied' ? '/?signin=denied' : '/?signin=failed')
    }
  })

  // Other apps under the same domain count as same-site, so the origin is checked here
  // and SameSite alone is not relied on.
  app.post('/api/auth/logout', (req, res) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: 'wrong origin' })
    dropCookie(res, 'session')
    res.json({ ok: true })
  })

  app.get('/api/auth/me', (req, res) => {
    res.set('Cache-Control', 'no-store').json({ enabled: true, user: signedIn(req) })
  })

  function sameOrigin(req) {
    return req.get('origin') === base.origin
  }

  // For requests that change something, also require that the page is this app's own.
  return (req) => {
    const user = signedIn(req)
    if (!user) return null
    if (!['GET', 'HEAD'].includes(req.method) && !sameOrigin(req)) return null
    return user
  }
}
