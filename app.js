// Notepad: a page shows one note, /n/<id>. Opening another note is a new page load, so all
// the state below belongs to one note.
//
// Rules that protect the note:
//  - The editor is read-only until the saved note has loaded, or loading has failed and a
//    copy with a known version is on this device.
//  - Every save carries the version it started from. If the saved note has moved on, the
//    server refuses (409) and the page asks which one to keep. The other goes to History.
//  - What is typed is written to this device first ("draft"), then sent. It stays a draft
//    until the server has confirmed it.
;(function () {
  'use strict'

  var SAVE_AFTER_MS = 500
  var REQUEST_TIMEOUT_MS = 20000

  // Which note, and whose. The person is known from the last visit until the server says.
  // What is kept on this device is filed under both, so that two people using one browser
  // do not see each other's notes.
  var inAddress = /^\/n\/(\d{1,9})$/.exec(location.pathname)
  var noteId = inAddress ? Number(inAddress[1]) : null
  var person = localStorage.getItem('notepad-person')
  function kept(what) {
    return what + ':' + person + ':' + noteId
  }
  function lastNote(id) {
    var key = 'notepad-last:' + person
    if (id) localStorage.setItem(key, String(id))
    return Number(localStorage.getItem(key)) || null
  }

  // Looked up once, before the note is on the page, so nothing in the note can stand in for them.
  var signin = {
    dialog: document.getElementById('signin'),
    central: document.getElementById('signin-central'),
    details: document.getElementById('signin-details'),
    message: document.getElementById('signin-message'),
    form: document.getElementById('signin-form'),
    password: document.getElementById('signin-password'),
  }

  // ---- cleaning -------------------------------------------------------------------------

  // For the saved note and for History: keeps how it looks, removes anything that can run
  // or submit. (Event handlers and javascript: links are always removed by DOMPurify.)
  function cleanStored(html) {
    return DOMPurify.sanitize(String(html || ''), {
      USE_PROFILES: { html: true },
      FORBID_TAGS: ['style', 'form', 'input', 'button', 'textarea', 'select', 'option', 'dialog', 'video', 'audio', 'source', 'track', 'template', 'slot'],
      FORBID_ATTR: ['srcset', 'contenteditable', 'autofocus', 'action', 'formaction', 'ping'],
    })
  }

  // For paste and drop: basic formatting and links only. No styles, classes, images.
  function cleanPasted(html) {
    var holder = document.implementation.createHTMLDocument('').body
    holder.innerHTML = DOMPurify.sanitize(String(html || ''), {
      ALLOWED_TAGS: ['a', 'b', 'strong', 'i', 'em', 'u', 's', 'strike', 'del', 'code', 'pre', 'p', 'div', 'br', 'ul', 'ol', 'li',
        'blockquote', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'hr', 'span', 'sub', 'sup', 'table', 'thead', 'tbody', 'tr', 'td', 'th'],
      ALLOWED_ATTR: ['href', 'colspan', 'rowspan'],
      ALLOW_DATA_ATTR: false,
      ALLOW_ARIA_ATTR: false,
    })
    // A link that lost its address is only text.
    holder.querySelectorAll('a:not([href])').forEach(function (link) {
      link.replaceWith.apply(link, Array.prototype.slice.call(link.childNodes))
    })
    return holder.innerHTML
  }

  // ---- signing in -----------------------------------------------------------------------

  // Asks how to sign in. The central login leaves this page and comes back signed in;
  // the password is resolved to the caller.
  var signinMessages = {
    denied: 'This account cannot open the notepad.',
    expired: 'Signing in took too long. Please try again.',
    failed: 'Signing in did not work. Please try again.',
    unavailable: 'The login server is not reachable. Use the password for now.',
  }
  var signinProblem = signinMessages[new URLSearchParams(location.search).get('signin')] || ''
  if (location.search) history.replaceState(null, '', location.pathname)

  var leaving = false // going to the login server: the draft is on this device, no warning needed
  var signinPending = null
  function askToSignIn(message) {
    if (signinPending) return signinPending
    signinPending = new Promise(async function (resolve) {
      var enabled = await fetch('/api/auth/me')
        .then(function (response) { return response.json() })
        .then(function (data) { return !!data.enabled })
        .catch(function () { return false })
      signin.central.hidden = !enabled
      signin.details.open = !enabled
      signin.message.textContent = message
      signin.central.onclick = async function () {
        // Unsaved text waits on this device. If it cannot, the browser warns before leaving.
        leaving = !dirty || (await keepDraft())
        localStorage.removeItem('notepad-person') // someone else may sign in
        location.href = '/api/auth/login?next=' + encodeURIComponent(location.pathname)
      }
      signin.form.onsubmit = function (event) {
        event.preventDefault()
        var entered = signin.password.value
        signin.password.value = ''
        signin.dialog.close()
        if (window.notepad && !window.notepad.ready) window.notepad.state = 'loading'
        signinPending = null
        resolve(entered)
      }
      signin.dialog.oncancel = function (event) { event.preventDefault() }
      // Chrome closes a dialog on the second Escape whatever oncancel says.
      signin.dialog.onclose = function () {
        if (signinPending && !signin.dialog.open) signin.dialog.showModal()
      }
      if (window.notepad && !window.notepad.ready) window.notepad.state = 'signin'
      if (!signin.dialog.open) signin.dialog.showModal()
      if (!enabled) signin.password.focus()
    })
    return signinPending
  }

  // The central login is a cookie. A saved password is sent along if there is one.
  // On 401 the dialog asks how to sign in. Rejects when the network fails or times out.
  async function api(url, options) {
    options = options || {}
    var message = signinProblem
    signinProblem = ''
    while (true) {
      var headers = Object.assign({}, options.headers || {})
      var password = localStorage.getItem('notepad-password')
      if (password) headers['x-notepad-password'] = password
      var abort = new AbortController()
      var timeout = setTimeout(function () { abort.abort() }, REQUEST_TIMEOUT_MS)
      var response
      try {
        response = await fetch(url, Object.assign({ cache: 'no-store' }, options, { headers: headers, signal: abort.signal }))
      } finally {
        clearTimeout(timeout)
      }
      if (response.status === 429) {
        message = 'Too many wrong passwords. Wait 15 minutes, or use Sign in.'
      } else if (response.status !== 401) {
        return response
      } else if (password) {
        message = 'That password is not right.'
      }
      localStorage.removeItem('notepad-password')
      localStorage.setItem('notepad-password', await askToSignIn(message))
    }
  }

  function postJson(url, data) {
    return sendJson('POST', url, data)
  }
  function sendJson(method, url, data) {
    return api(url, { method: method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) })
  }

  function noteUrl(rest) {
    return '/api/notes/' + noteId + (rest || '')
  }

  // Before there were several notes, this device filed its copies without a name.
  async function adoptOldCopies() {
    try {
      var draft = await localforage.getItem('draft')
      if (draft && !(await localforage.getItem(kept('draft')))) await localforage.setItem(kept('draft'), draft)
      await localforage.removeItem('draft')
    } catch (error) {}
  }

  // Where the caret is, counted in characters, to put it back after the note is refilled.
  function caretOffset() {
    var selection = window.getSelection()
    if (document.activeElement !== editor || !selection.rangeCount) return null
    var range = selection.getRangeAt(0).cloneRange()
    range.setStart(editor, 0)
    return range.toString().length
  }
  function placeCaret(offset) {
    var walker = document.createTreeWalker(editor, NodeFilter.SHOW_TEXT)
    var node
    while ((node = walker.nextNode())) {
      if (offset <= node.length) return window.getSelection().collapse(node, offset)
      offset -= node.length
    }
  }

  // ---- the note -------------------------------------------------------------------------

  var editor = null
  var shown = null // the saved body the editor was last filled from
  var baseVersion = null // version of the saved note that the editor's content started from
  var dirty = false // the editor has changes the server has not confirmed
  var changes = 0 // counts edits, to notice typing during a save
  var saving = false
  var saveTimer = null
  var retryTimer = null
  var retryDelay = 3000
  var unconfirmed = null // body of a save that got no answer: it may have arrived
  var keepReason = null // makes the next save keep the replaced note in History
  var theirs = null // the saved note that a conflict is about
  var lastRefresh = 0
  var plainPaste = false

  // Puts unsaved text on this device. False when the browser refuses (private mode, no space).
  async function keepDraft() {
    try {
      await localforage.setItem(kept('draft'), { body: editor.innerHTML, baseVersion: baseVersion, keep: keepReason, at: Date.now() })
      return true
    } catch (error) {
      return false
    }
  }

  var numbers = new Intl.NumberFormat()
  var dates = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
  function characters(count) {
    return numbers.format(count) + (count === 1 ? ' character' : ' characters')
  }
  function textLength(html) {
    var holder = document.implementation.createHTMLDocument('').body
    holder.innerHTML = cleanStored(html)
    return holder.textContent.length
  }

  var reasons = {
    edit: 'Earlier version',
    refused: 'Typed in an old copy of this page, not saved to the note',
    shrink: 'Before a large deletion',
    replaced: 'Replaced when a conflict was settled',
    discarded: 'Set aside when a conflict was settled',
    restore: 'Before an older version was restored',
  }

  var statusTexts = {
    loading: 'Loading…',
    saved: 'Saved',
    saving: 'Saving…',
    offline: 'Offline, will retry',
    'offline-copy': 'Offline copy',
    error: 'Not saved',
    conflict: 'Not saved',
    failed: 'Not loaded',
    gone: 'Not available',
    signin: 'Sign in to open the note',
  }

  var app = new Vue({
    el: '#app',
    data: {
      state: 'loading',
      ready: false, // the editor can be typed in
      count: null,
      versions: [],
      historyLoading: false,
      historyError: '',
      preview: null,
      conflictMine: '',
      conflictTheirs: '',
      conflictError: '',
      conflictBusy: false,
      notes: [],
      noteId: noteId,
      listError: '',
      busy: false,
      ask: null, // the question in the confirm dialog
    },
    computed: {
      statusText: function () { return statusTexts[this.state] },
      countText: function () { return characters(this.count) },
      canRestore: function () { return this.ready && this.state === 'saved' },
      current: function () {
        var id = this.noteId
        return this.notes.find(function (note) { return note.id === id }) || null
      },
      title: function () { return this.current ? this.nameOf(this.current) : 'Notepad' },
      personal: function () { return this.notes.filter(function (note) { return !note.shared }) },
      shared: function () { return this.notes.filter(function (note) { return note.shared }) },
      previewTitle: function () { return this.preview ? this.preview.when : '' },
    },
    watch: {
      title: function (title) {
        document.title = this.current ? title + ' · Notepad' : 'Notepad'
      },
    },
    mounted: async function () {
      var self = this
      window.notepad = this
      editor = this.$refs.note
      editor.addEventListener('input', this.changed)
      editor.addEventListener('keydown', this.keydown)
      editor.addEventListener('paste', this.paste)
      editor.addEventListener('drop', this.drop)
      editor.addEventListener('click', this.click)
      this.$refs.conflict.addEventListener('cancel', function (event) { event.preventDefault() })
      this.$refs.history.addEventListener('close', function () { self.preview = null })

      window.addEventListener('beforeunload', function (event) {
        if (leaving || (!dirty && !saving)) return
        event.preventDefault()
        event.returnValue = ''
      })
      window.addEventListener('online', function () { self.retryNow() })
      window.addEventListener('focus', function () { self.refresh() })
      setInterval(function () { // someone else may be writing in a shared note
        if (self.current && self.current.shared && document.visibilityState === 'visible') self.refresh()
      }, 8000)
      document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'hidden') self.saveNow()
        else self.refresh()
      })
      window.addEventListener('pagehide', function () { self.saveNow() })
      document.addEventListener('keydown', function (event) {
        if ((event.ctrlKey || event.metaKey) && !event.altKey && (event.key === 's' || event.key === 'S')) {
          event.preventDefault()
          self.saveNow()
        }
      })

      // Something to read while the saved note loads. Still read-only.
      if (person && noteId === null) noteId = this.noteId = lastNote()
      if (person && noteId !== null) try {
        var cache = await localforage.getItem(kept('cache'))
        var draft = await localforage.getItem(kept('draft'))
        var first = (draft && draft.body) || (cache && cache.body)
        if (typeof first === 'string' && shown === null) editor.innerHTML = cleanStored(first)
      } catch (error) {}
      this.load()
    },
    methods: {
      fill: function (body) {
        if (shown !== body || dirty) editor.innerHTML = cleanStored(body)
        shown = body
        this.count = editor.textContent.length
      },
      editable: function (yes) {
        this.ready = yes
        editor.contentEditable = yes ? 'true' : 'false'
        editor.setAttribute('aria-readonly', yes ? 'false' : 'true')
        editor.setAttribute('aria-busy', yes || this.state === 'failed' || this.state === 'conflict' || this.state === 'gone' ? 'false' : 'true')
      },

      // ---- loading ----
      load: async function () {
        clearTimeout(retryTimer)
        var data
        try {
          if (!this.ready) this.state = 'loading'
          if (!this.notes.length) await this.loadNotes()
          var response = await api(noteUrl())
          if (response.status === 404) return this.gone()
          if (!response.ok) throw new Error('load failed: ' + response.status)
          data = await response.json()
          if (typeof data.body !== 'string') throw new Error('load failed: no body')
        } catch (error) {
          return this.loadFailed()
        }
        lastRefresh = Date.now()
        retryDelay = 3000
        var version = Number.isInteger(data.version) ? data.version : null
        var draft = null
        try { draft = await localforage.getItem(kept('draft')) } catch (error) {}
        if (theirs) return // a conflict is being settled
        if (dirty) return this.save() // typed while offline: the save checks the version
        if (draft && typeof draft.body === 'string' && draft.body !== data.body) {
          // Changes from an earlier visit that never reached the server.
          baseVersion = draft.baseVersion === undefined ? null : draft.baseVersion
          keepReason = draft.keep || null
          this.fill(draft.body)
          shown = null
          dirty = true
          if (baseVersion === version) {
            this.state = 'saving'
            this.editable(true)
            return this.save()
          }
          return this.conflict({ version: version, body: data.body })
        }
        if (draft) localforage.removeItem(kept('draft')).catch(function () {})
        baseVersion = version
        this.fill(data.body)
        this.state = 'saved'
        this.editable(true)
        localforage.setItem(kept('cache'), { body: data.body, version: version }).catch(function () {})
      },
      // Learns who this is and which notes there are, and settles which one to show.
      loadNotes: async function () {
        var response = await api('/api/notes')
        if (!response.ok) throw new Error('list failed: ' + response.status)
        var data = await response.json()
        if (data.person.id !== person) {
          if (!this.ready) editor.innerHTML = '' // may be another person's copy
          person = data.person.id
          localStorage.setItem('notepad-person', person)
          if (!inAddress) noteId = null
        }
        this.notes = data.notes
        var known = function (id) { return data.notes.some(function (note) { return note.id === id }) }
        if (!inAddress && !known(noteId)) {
          var last = lastNote()
          var mine = data.notes.find(function (note) { return !note.shared })
          noteId = known(last) ? last : (mine || data.notes[0]).id
        }
        this.noteId = noteId
        if (known(noteId)) {
          lastNote(noteId)
          if (location.pathname !== '/n/' + noteId) history.replaceState(null, '', '/n/' + noteId)
        }
        if (noteId === 1 && known(1)) await adoptOldCopies()
        ;['cache', 'note'].forEach(function (old) { localforage.removeItem(old).catch(function () {}) })
      },
      // Deleted, or no longer shared with this person. Unsaved typing stays readable and on this device.
      gone: function () {
        clearTimeout(saveTimer)
        clearTimeout(retryTimer)
        if (!dirty) {
          editor.innerHTML = ''
          localforage.removeItem(kept('cache')).catch(function () {})
        }
        this.state = 'gone'
        this.editable(false)
      },
      // The server did not answer. With a versioned copy on this device, typing is safe:
      // the save will be checked against the version when the connection is back.
      loadFailed: async function () {
        var self = this
        if (!this.ready && person && noteId !== null) {
          var cache = null
          var draft = null
          try {
            cache = await localforage.getItem(kept('cache'))
            draft = await localforage.getItem(kept('draft'))
          } catch (error) {}
          if (draft && typeof draft.body === 'string') {
            baseVersion = draft.baseVersion === undefined ? null : draft.baseVersion
            keepReason = draft.keep || null
            this.fill(draft.body)
            shown = null
            dirty = true
            this.state = 'offline'
            this.editable(true)
          } else if (cache && typeof cache.body === 'string' && Number.isInteger(cache.version)) {
            baseVersion = cache.version
            this.fill(cache.body)
            this.state = 'offline-copy'
            this.editable(true)
          } else {
            this.state = 'failed'
            this.editable(false)
          }
        } else if (!this.ready) {
          this.state = 'failed'
          this.editable(false)
        }
        clearTimeout(retryTimer)
        retryTimer = setTimeout(function () { self.load() }, retryDelay)
        retryDelay = Math.min(retryDelay * 2, 30000)
      },
      // Picks up changes made on another device, when this one has nothing unsaved.
      refresh: async function () {
        if (!this.ready || dirty || saving || theirs || this.$refs.history.open) return
        if (this.state !== 'saved' || Date.now() - lastRefresh < 5000) return
        lastRefresh = Date.now()
        try {
          var response = await api(noteUrl('?since=' + baseVersion))
          if (response.status === 404 && !dirty && !saving) return this.gone()
          if (response.status === 204 || !response.ok) return
          var data = await response.json()
          if (typeof data.body !== 'string' || !Number.isInteger(data.version)) return
          if (dirty || saving || theirs || data.version === baseVersion) return
          baseVersion = data.version
          var caret = caretOffset()
          this.fill(data.body)
          if (caret !== null) placeCaret(caret)
          localforage.setItem(kept('cache'), { body: data.body, version: data.version }).catch(function () {})
        } catch (error) {}
      },

      // ---- saving ----
      changed: function () {
        if (!this.ready) return
        var self = this
        dirty = true
        changes += 1
        if (this.state === 'saved' || this.state === 'offline-copy') this.state = navigator.onLine === false ? 'offline' : 'saving'
        clearTimeout(saveTimer)
        saveTimer = setTimeout(function () { self.save() }, SAVE_AFTER_MS)
      },
      saveNow: function () {
        if (!dirty || !this.ready) return
        clearTimeout(saveTimer)
        this.save()
      },
      retryNow: function () {
        clearTimeout(retryTimer)
        retryDelay = 3000
        if (dirty && this.ready) return this.save()
        if (this.state === 'failed' || this.state === 'offline-copy' || this.state === 'loading') return this.load()
      },
      save: async function () {
        var self = this
        if (theirs || !dirty || !this.ready) return
        if (saving) {
          keepDraft() // sent when the running save ends
          return
        }
        saving = true
        clearTimeout(retryTimer)
        var seen = changes
        var body = editor.innerHTML
        var sent = { body: body }
        if (baseVersion !== null) sent.baseVersion = baseVersion
        if (keepReason) sent.keep = keepReason
        await keepDraft()
        var response = null
        var data = null
        try {
          response = await postJson(noteUrl(), sent)
          data = await response.json()
        } catch (error) {
          data = null
        }
        saving = false
        if (response && response.status === 404) return this.gone()
        if (response && response.status === 409 && data && typeof data.body === 'string') {
          if (data.body !== body && data.body !== unconfirmed) return this.conflict(data)
          // The saved note is what this page sent earlier: that save arrived, its answer did not.
          unconfirmed = null
          if (data.body !== body) {
            baseVersion = data.version
            return this.save()
          }
          response = { ok: true }
        }
        if (!response || !response.ok || !data) {
          if (!response || response.ok || response.status >= 500) unconfirmed = body
          this.state = response ? 'error' : 'offline'
          retryTimer = setTimeout(function () { self.save() }, retryDelay)
          retryDelay = Math.min(retryDelay * 2, 30000)
          return
        }
        retryDelay = 3000
        unconfirmed = null
        keepReason = null
        if (Number.isInteger(data.version)) baseVersion = data.version
        shown = null
        try { await localforage.setItem(kept('cache'), { body: body, version: baseVersion }) } catch (error) {}
        if (seen !== changes) return this.save()
        dirty = false
        this.count = editor.textContent.length
        this.state = 'saved'
        try {
          await localforage.removeItem(kept('draft'))
          if (dirty) await keepDraft()
        } catch (error) {}
      },

      // ---- conflict ----
      conflict: function (saved) {
        theirs = { version: Number.isInteger(saved.version) ? saved.version : null, body: saved.body }
        this.state = 'conflict'
        this.editable(false)
        this.conflictMine = characters(editor.textContent.length)
        this.conflictTheirs = characters(textLength(saved.body))
        this.conflictError = ''
        this.conflictBusy = false
        this.showConflict()
      },
      showConflict: function () {
        if (this.$refs.history.open) this.$refs.history.close()
        if (!this.$refs.conflict.open) this.$refs.conflict.showModal()
      },
      keepMine: function () {
        if (!theirs) return
        baseVersion = theirs.version
        keepReason = 'replaced'
        theirs = null
        this.$refs.conflict.close()
        this.state = 'saving'
        this.editable(true)
        this.save()
      },
      takeTheirs: async function () {
        if (!theirs) return
        this.conflictBusy = true
        this.conflictError = ''
        try {
          var response = await postJson(noteUrl('/history'), { body: editor.innerHTML })
          if (!response.ok) throw new Error('not kept')
        } catch (error) {
          this.conflictBusy = false
          this.conflictError = 'The note on this device could not be put in History, so nothing was changed. Try again.'
          return
        }
        theirs = null
        dirty = false
        shown = null
        try { await localforage.removeItem(kept('draft')) } catch (error) {}
        this.$refs.conflict.close()
        this.state = 'loading'
        this.load()
      },

      // ---- the list of notes ----
      nameOf: function (note) {
        return note.title || 'Empty note'
      },
      whenOf: function (note) {
        var when = note.updatedAt ? dates.format(new Date(note.updatedAt)) : ''
        return note.shared && !note.mine && note.owner ? 'From ' + note.owner + (when ? ' · ' + when : '') : when
      },
      openNotes: async function () {
        this.listError = ''
        this.$refs.notes.showModal()
        try {
          await this.settle()
          await this.loadNotes()
        } catch (error) {
          this.listError = 'The list could not be updated. Check the connection.'
        }
      },
      closeNotes: function () {
        this.$refs.notes.close()
      },
      // Waits until everything typed is saved. False when that takes too long.
      settle: async function () {
        if (this.state === 'gone') return true
        this.saveNow()
        for (var waited = 0; (dirty || saving) && waited < 8000; waited += 100) {
          await new Promise(function (done) { setTimeout(done, 100) })
        }
        return !dirty && !saving
      },
      // Runs one change to the list, never while this note has unsaved text.
      act: async function (work) {
        if (this.busy) return
        this.busy = true
        this.listError = ''
        try {
          if (!(await this.settle())) {
            this.listError = 'This note is not saved yet. Wait until it says Saved, then try again.'
          } else {
            await work.call(this)
          }
        } catch (error) {
          this.listError = 'That did not work. Check the connection and try again.'
        }
        this.busy = false
      },
      go: function (id) {
        if (id === this.noteId && this.state !== 'gone') return this.closeNotes()
        this.act(function () { location.href = '/n/' + id })
      },
      create: function (shared) {
        this.act(async function () {
          var response = await postJson('/api/notes', { shared: shared })
          if (!response.ok) throw new Error('not created')
          location.href = '/n/' + (await response.json()).id
        })
      },
      askShare: function () {
        this.ask = this.current.shared
          ? { title: 'Make this note personal?', text: 'Only you will be able to open it. Everyone else loses access.', yes: 'Make it personal', run: this.share.bind(this, false) }
          : { title: 'Share this note?', text: 'Everyone who can open Notepad will be able to read and edit it.', yes: 'Share', run: this.share.bind(this, true) }
        this.$refs.confirm.showModal()
      },
      askDelete: function () {
        this.ask = {
          title: 'Delete this note?',
          text: '“' + this.title + '” will be removed' + (this.current.shared ? ' for everyone.' : '.'),
          yes: 'Delete',
          run: this.remove,
        }
        this.$refs.confirm.showModal()
      },
      answer: function (yes) {
        var run = this.ask.run
        this.$refs.confirm.close()
        if (yes) run()
      },
      share: function (shared) {
        this.act(async function () {
          var response = await sendJson('PATCH', noteUrl(), { shared: shared })
          if (!response.ok) throw new Error('not changed')
          await this.loadNotes()
        })
      },
      remove: function () {
        this.act(async function () {
          var response = await sendJson('DELETE', noteUrl(), {})
          if (!response.ok) throw new Error('not deleted')
          location.href = '/'
        })
      },

      // ---- history ----
      openHistory: async function () {
        this.preview = null
        this.historyError = ''
        this.historyLoading = true
        this.$refs.history.showModal()
        try {
          var response = await api(noteUrl('/history'))
          if (!response.ok) throw new Error('history failed')
          var data = await response.json()
          this.versions = data.versions.map(function (version) {
            return {
              id: version.id,
              when: dates.format(new Date(version.savedAt)),
              size: characters(version.length),
              why: reasons[version.reason] || reasons.edit,
            }
          })
        } catch (error) {
          this.versions = []
          this.historyError = 'History could not be loaded. Check the connection and open it again.'
        }
        this.historyLoading = false
      },
      closeHistory: function () {
        this.$refs.history.close()
      },
      openVersion: async function (version) {
        this.historyError = ''
        try {
          var response = await api(noteUrl('/history/' + version.id))
          if (!response.ok) throw new Error('version failed')
          var data = await response.json()
          this.preview = { when: version.when, html: cleanStored(data.body) }
          this.$refs.historyScroll.scrollTop = 0
          this.$refs.historyScroll.focus()
        } catch (error) {
          this.historyError = 'That version could not be opened. Try again.'
        }
      },
      restore: function () {
        if (!this.preview || !this.canRestore) return
        editor.innerHTML = this.preview.html
        shown = null
        dirty = true
        changes += 1
        keepReason = 'restore'
        this.state = 'saving'
        this.closeHistory()
        window.scrollTo(0, 0)
        this.save()
      },

      // ---- typing helpers ----
      keydown: function (event) {
        plainPaste = (event.ctrlKey || event.metaKey) && event.shiftKey && (event.key === 'v' || event.key === 'V')
      },
      paste: function (event) {
        var plain = plainPaste
        plainPaste = false
        var data = event.clipboardData
        if (!data || !this.ready) return
        var html = data.getData('text/html')
        var text = data.getData('text/plain')
        if (plain && text) {
          event.preventDefault()
          document.execCommand('insertText', false, text)
        } else if (html) {
          event.preventDefault()
          document.execCommand('insertHTML', false, cleanPasted(html))
        }
        // Otherwise the browser pastes plain text itself.
      },
      drop: function (event) {
        var data = event.dataTransfer
        var html = data && data.getData('text/html')
        if (!html || !this.ready) return
        event.preventDefault()
        var range = document.caretRangeFromPoint ? document.caretRangeFromPoint(event.clientX, event.clientY) : null
        if (range) {
          var selection = window.getSelection()
          selection.removeAllRanges()
          selection.addRange(range)
        }
        editor.focus()
        document.execCommand('insertHTML', false, cleanPasted(html))
      },
      // Links in an editable page do not open on a plain click. Ctrl or Cmd + click opens them.
      click: function (event) {
        if (!(event.ctrlKey || event.metaKey)) return
        var link = event.target.closest && event.target.closest('a[href]')
        if (!link || !/^(https?:|mailto:)/i.test(link.href)) return
        event.preventDefault()
        window.open(link.href, '_blank', 'noopener,noreferrer')
      },
    },
  })

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('/sw.js').catch(function () {})
    })
  }
})()
