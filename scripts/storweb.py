#!/usr/bin/env python3
"""Read-only web interface to an atom store: browse, search, view and download.

Users sign in with Google and see only the folders the node's operator listed for
them. Setup is in doc/stor/web.md.

  storweb.py adduser --out STORE --secret F google:EMAIL --read FOLDER... | --read-all
  storweb.py deluser --out STORE --secret F google:EMAIL
  storweb.py users   --out STORE --secret F
  storweb.py serve   --out STORE --secret F --client CLIENT.json --url https://HOST[:PORT]
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import blake3

import atomstore
from atomstore import ATOM, Reader, load_secret

SESSION_DAYS = 30
SESSION_COOKIE = "__Host-storsid"
STATE_COOKIE = "__Host-storstate"
SEARCH_LIMIT = 500
GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO = "https://openidconnect.googleapis.com/v1/userinfo"

# Types a browser may display. Everything else is only ever sent as a download: a stored
# HTML or SVG file shown from this origin could run script as the signed-in user.
INLINE = {
    "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif",
    "webp": "image/webp", "bmp": "image/bmp",
    "mp4": "video/mp4", "m4v": "video/mp4", "mov": "video/quicktime", "webm": "video/webm",
    "mp3": "audio/mpeg", "m4a": "audio/mp4", "ogg": "audio/ogg", "wav": "audio/wav", "flac": "audio/flac",
    "pdf": "application/pdf",
}
for _e in "txt md log csv json py c h cc cpp hpp js sh yml yaml toml ini".split():
    INLINE[_e] = "text/plain; charset=utf-8"


def norm(path):
    return "/".join(p for p in path.split("/") if p not in ("", "."))


def within(path, folder):
    return folder == "" or path == folder or path.startswith(folder + "/")


class Users:
    """Who may sign in, what they may read, and their sessions: STORE/web/web.db,
    encrypted with a key derived from the master secret."""

    def __init__(self, out, secret):
        if atomstore.sqlcipher is None:
            sys.exit("needs the sqlcipher3 module (pip install sqlcipher3-binary)")
        os.makedirs(os.path.join(out, "web"), mode=0o700, exist_ok=True)
        self.path = os.path.join(out, "web", "web.db")
        self.key = blake3.blake3(secret, derive_key_context="stor web users db key v1").hexdigest()
        with self._open() as db:
            db.execute("create table if not exists users (identity TEXT PRIMARY KEY, added INTEGER NOT NULL)")
            db.execute("create table if not exists grants (identity TEXT NOT NULL, folder TEXT NOT NULL,"
                       " PRIMARY KEY (identity, folder))")
            db.execute("create table if not exists sessions (hash TEXT PRIMARY KEY, identity TEXT NOT NULL,"
                       " expiry INTEGER NOT NULL)")
        os.chmod(self.path, 0o600)

    def _open(self):
        db = atomstore.sqlcipher.connect(self.path, timeout=30)
        db.execute("pragma key = \"x'%s'\"" % self.key)
        return _Closing(db)

    def add(self, identity, folders):
        with self._open() as db:
            db.execute("insert or ignore into users values (?,?)", (identity, int(time.time())))
            db.execute("delete from grants where identity=?", (identity,))
            db.executemany("insert or ignore into grants values (?,?)", [(identity, f) for f in folders])

    def remove(self, identity):
        with self._open() as db:
            for t in ("users", "grants", "sessions"):
                db.execute("delete from %s where identity=?" % t, (identity,))

    def listing(self):
        with self._open() as db:
            return [(i, self._folders(db, i)) for (i,) in db.execute("select identity from users order by identity")]

    def _folders(self, db, identity):
        return [r[0] for r in db.execute("select folder from grants where identity=? order by folder", (identity,))]

    def new_session(self, identity):
        """A session token for a listed user, or None."""
        with self._open() as db:
            if not db.execute("select 1 from users where identity=?", (identity,)).fetchone():
                return None
            token = secrets.token_urlsafe(32)
            db.execute("delete from sessions where expiry < ?", (int(time.time()),))
            db.execute("insert into sessions values (?,?,?)",
                       (_hash(token), identity, int(time.time()) + SESSION_DAYS * 86400))
            return token

    def session(self, token):
        """(identity, folders) for a live session of a user who is still listed, or None."""
        with self._open() as db:
            r = db.execute("select s.identity from sessions s join users u on u.identity=s.identity"
                           " where s.hash=? and s.expiry > ?", (_hash(token), int(time.time()))).fetchone()
            return (r[0], self._folders(db, r[0])) if r else None

    def end_session(self, token):
        with self._open() as db:
            db.execute("delete from sessions where hash=?", (_hash(token),))


class _Closing:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, exc_type, *_):
        if exc_type is None:
            self.db.commit()
        self.db.close()


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    """The folder tree and file contents. All store access runs on one thread, which owns
    the index connection; a download takes it one MiB at a time."""

    def __init__(self, out, secret):
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.pool.submit(self._load, out, secret).result()

    def _load(self, out, secret):
        self.reader = Reader(out, secret)
        self.files = {}              # path -> (b3sum, size)
        self.dirs = {"": (set(), set())}   # path -> (subdirectory names, file names)
        for rel, b3, size in self.reader.db.execute("select relpath, b3sum, size from relpaths"):
            parts = norm(rel).split("/")
            if parts == [""] or ".." in parts:
                continue
            parent = ""
            for name in parts[:-1]:
                cur = parent + "/" + name if parent else name
                self.dirs[parent][0].add(name)
                self.dirs.setdefault(cur, (set(), set()))
                parent = cur
            self.dirs[parent][1].add(parts[-1])
            self.files["/".join(parts)] = (b3, size)

    def list(self, path, folders):
        """The entries of a folder that this user may know about, or None. A file's path
        gives its folder's entries, with the file's name as "open"."""
        if path not in self.dirs and path in self.files and any(within(path, f) for f in folders):
            parent, _, name = path.rpartition("/")
            listing = self.list(parent, folders)
            return listing and dict(listing, open=name)
        if path not in self.dirs:
            return None
        subdirs, names = self.dirs[path]
        join = (path + "/" if path else "").__add__
        if any(within(path, f) for f in folders):
            names = sorted(names, key=str.lower)
        else:
            # An ancestor of a granted folder: show only the way down to it.
            subdirs = [d for d in subdirs if any(within(f, join(d)) for f in folders)]
            names = []
            if not subdirs and path:
                return None
        return {"path": path, "dirs": sorted(subdirs, key=str.lower),
                "files": [{"name": n, "size": self.files[join(n)][1]} for n in names]}

    def search(self, query, folders):
        terms = query.lower().split()
        found = []
        if terms:
            for path, (_, size) in self.files.items():
                low = path.lower()
                if all(t in low for t in terms) and any(within(path, f) for f in folders):
                    found.append({"path": path, "size": size})
                    if len(found) > SEARCH_LIMIT:
                        break
        more = len(found) > SEARCH_LIMIT
        return {"results": sorted(found[:SEARCH_LIMIT], key=lambda r: r["path"].lower()), "more": more}

    def read(self, b3, offset, size):
        return self.pool.submit(self.reader.read_range, b3, offset, size).result()


def parse_range(header, size):
    """(start, end) inclusive for a single byte range, None to send everything,
    or False if the range cannot be satisfied."""
    if not header or not header.startswith("bytes=") or "," in header:
        return None
    a, _, b = header[6:].strip().partition("-")
    try:
        if a == "":
            n = int(b)
            return (max(size - n, 0), size - 1) if n > 0 and size else False
        start, end = int(a), int(b) if b else size - 1
    except ValueError:
        return None
    if start >= size or end < start:
        return False
    return start, min(end, size - 1)


class Google:
    """The OpenID Connect code flow. client is the JSON file Google's console offers."""

    def __init__(self, client, base_url):
        c = client.get("web", client)
        self.id, self.secret = c["client_id"], c["client_secret"]
        self.auth_uri = c.get("auth_uri", GOOGLE_AUTH)
        self.token_uri = c.get("token_uri", GOOGLE_TOKEN)
        self.userinfo_uri = c.get("userinfo_uri", GOOGLE_USERINFO)
        self.redirect = base_url + "/auth/callback"

    def start_url(self, state):
        return self.auth_uri + "?" + urllib.parse.urlencode({
            "client_id": self.id, "redirect_uri": self.redirect, "response_type": "code",
            "scope": "openid email", "state": state, "prompt": "select_account"})

    def identity(self, code):
        """google:EMAIL for an authorization code, asking Google directly over TLS."""
        body = urllib.parse.urlencode({
            "code": code, "client_id": self.id, "client_secret": self.secret,
            "redirect_uri": self.redirect, "grant_type": "authorization_code"}).encode()
        with urllib.request.urlopen(self.token_uri, body, timeout=20) as r:
            access = json.load(r)["access_token"]
        req = urllib.request.Request(self.userinfo_uri, headers={"Authorization": "Bearer " + access})
        with urllib.request.urlopen(req, timeout=20) as r:
            claims = json.load(r)
        if claims.get("email_verified") not in (True, "true") or not claims.get("email"):
            raise ValueError("Google did not return a verified email address")
        return "google:" + claims["email"].lower()


PAGE = """<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>stor</title>
<style>
 body{font:16px system-ui,sans-serif;margin:0 auto;max-width:60rem;padding:1rem}
 header{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
 input{flex:1;min-width:10rem;font:inherit;padding:.3rem}
 nav{margin:.8rem 0;word-break:break-all}
 li{display:flex;gap:.8rem;padding:.35rem 0;border-bottom:1px solid #8884}
 ul{list-style:none;padding:0} li a.name{flex:1;word-break:break-all} small{opacity:.7;white-space:nowrap}
 dialog{width:min(95vw,70rem);height:90vh;padding:.5rem}
 dialog img,dialog video{max-width:100%;max-height:80vh;display:block;margin:auto}
 dialog iframe{width:100%;height:80vh;border:0;background:#fff}
 dialog form{display:flex;gap:.5rem} dialog button{font:inherit;min-width:3rem;min-height:2.5rem}
 #prev{margin-left:auto} #body p{word-break:break-all}
</style>
<header><b>stor</b><input id="q" type="search" placeholder="Search names and folders" hidden>
<form method="post" action="/logout" id="out" hidden><button>Sign out</button></form></header>
<p id="login" hidden>A private family file archive, for invited people.
<a href="/auth/start">Sign in with Google</a> &middot; <a href="/privacy">Privacy</a></p>
<nav id="crumbs"></nav><p id="note"></p><ul id="list"></ul>
<dialog id="view"><form method="dialog"><button>Close</button>
<button type="button" id="prev" aria-label="Previous file">&lsaquo;</button>
<button type="button" id="next" aria-label="Next file">&rsaquo;</button></form><div id="body"></div></dialog>
<script src="/app.js"></script>
"""

SCRIPT = r"""'use strict';
const $ = id => document.getElementById(id);
const el = (tag, props) => Object.assign(document.createElement(tag), props || {});
const enc = encodeURIComponent;
const hashFor = p => '#/' + p.split('/').map(enc).join('/');
const size = n => { const u = ['B','KB','MB','GB']; let i = 0; while (n >= 1000 && i < 3) { n /= 1000; i++; }
  return (i ? n.toFixed(1) : n) + ' ' + u[i]; };
const kinds = {img: /\.(jpe?g|png|gif|webp|bmp)$/i, video: /\.(mp4|m4v|mov|webm)$/i,
  audio: /\.(mp3|m4a|ogg|wav|flac)$/i,
  iframe: /\.(pdf|txt|md|log|csv|json|py|c|h|cc|cpp|hpp|js|sh|yml|yaml|toml|ini)$/i};

async function api(url) {
  const r = await fetch(url);
  if (r.status === 401) { if (location.hash) sessionStorage.setItem('next', location.hash);
    $('login').hidden = false; $('q').hidden = $('out').hidden = true;
    $('list').replaceChildren(); $('crumbs').replaceChildren(); return null; }
  $('q').hidden = $('out').hidden = false;
  if (!r.ok) { $('note').textContent = r.status === 404 ? 'No such folder.' : 'Error ' + r.status;
    $('list').replaceChildren(); return null; }
  return r.json();
}

const kindOf = path => Object.keys(kinds).find(k => kinds[k].test(path));
// The file in the viewer, and the address to return to when it closes.
let shown = null, back = '#/';
// The viewable files of the current list, in the order shown, for the arrow keys.
let viewable = [];

function fill(path) {
  const kind = kindOf(path), node = el(kind, {src: '/file?path=' + enc(path)});
  if (kind === 'video' || kind === 'audio') node.controls = node.autoplay = true;
  const i = viewable.indexOf(path);
  const count = i < 0 ? '' : '  (' + (i + 1) + ' of ' + viewable.length + ')';
  $('body').replaceChildren(el('p', {textContent: path + count}), node);
  $('prev').disabled = i <= 0;
  $('next').disabled = i < 0 || i >= viewable.length - 1;
  shown = path;
}

function step(by) {
  const i = viewable.indexOf(shown), next = i < 0 ? undefined : viewable[i + by];
  if (next === undefined) return;
  fill(next);
  // Replace, so Back still leaves the viewer in one press.
  history.replaceState(null, '', hashFor(next));
}

document.addEventListener('keydown', e => {
  if (!$('view').open || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
  const by = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0;
  if (by) { e.preventDefault(); step(by); }
}, true);
$('prev').onclick = () => step(-1);
$('next').onclick = () => step(1);

// Swiping a photo. Not video or audio, whose sliders are dragged sideways, and not while
// zoomed in, when a sideways drag moves around the picture.
let touch = null;
$('body').addEventListener('touchstart', e => {
  const zoomed = window.visualViewport && window.visualViewport.scale > 1.05;
  touch = e.touches.length === 1 && e.target.tagName === 'IMG' && !zoomed
    ? {x: e.touches[0].clientX, y: e.touches[0].clientY} : null;
}, {passive: true});
$('body').addEventListener('touchend', e => {
  if (!touch) return;
  const dx = e.changedTouches[0].clientX - touch.x, dy = e.changedTouches[0].clientY - touch.y;
  touch = null;
  if (Math.abs(dx) > 50 && Math.abs(dx) > 1.5 * Math.abs(dy)) step(dx < 0 ? 1 : -1);
}, {passive: true});

function view(path, from) {
  fill(path);
  $('view').showModal();
  back = from !== undefined ? from : location.hash || '#/';
  if (from === undefined) history.pushState(null, '', hashFor(path));
  else history.replaceState(null, '', hashFor(path));
}

function row(label, path, bytes) {
  const li = el('li'), a = el('a', {className: 'name', textContent: label});
  const kind = kindOf(path);
  a.href = '/file?download=1&path=' + enc(path);
  if (kind) a.onclick = e => { e.preventDefault(); view(path); };
  li.append(a, el('small', {textContent: size(bytes)}),
    el('a', {textContent: 'Download', href: '/file?download=1&path=' + enc(path)}));
  return li;
}

function crumbs(path) {
  const parts = path ? path.split('/') : [];
  const out = [el('a', {textContent: 'All files', href: '#/'})];
  parts.forEach((p, i) => out.push(document.createTextNode(' / '),
    el('a', {textContent: p, href: hashFor(parts.slice(0, i + 1).join('/'))})));
  $('crumbs').replaceChildren(...out);
}

let latest = 0;
async function show() {
  const mine = ++latest, q = $('q').value.trim();
  const path = location.hash.slice(2).split('/').map(part => {
    try { return decodeURIComponent(part); } catch (e) { return part; } }).join('/');
  const data = await api(q ? '/api/search?q=' + enc(q) : '/api/list?path=' + enc(path));
  if (!data || mine !== latest) return;
  $('login').hidden = true;
  const next = sessionStorage.getItem('next');
  sessionStorage.removeItem('next');
  if (next && !location.hash) { location.hash = next; return; }
  $('note').textContent = '';
  if (q) {
    $('crumbs').replaceChildren();
    $('note').textContent = data.more ? 'Showing the first ' + data.results.length + ' matches.'
      : data.results.length + ' matches';
    viewable = data.results.map(r => r.path).filter(kindOf);
    $('list').replaceChildren(...data.results.map(r => row(r.path, r.path, r.size)));
    return;
  }
  crumbs(data.path);
  const base = data.path ? data.path + '/' : '';
  viewable = data.files.map(f => base + f.name).filter(kindOf);
  $('list').replaceChildren(
    ...data.dirs.map(d => { const li = el('li');
      li.append(el('a', {className: 'name', textContent: d + '/', href: hashFor(base + d)})); return li; }),
    ...data.files.map(f => row(f.name, base + f.name, f.size)));
  if (data.open) {
    const file = base + data.open;
    if (kindOf(file)) view(file, hashFor(data.path));
    else $('note').replaceChildren(el('a', {textContent: 'Download ' + data.open,
      href: '/file?download=1&path=' + enc(file)}));
  }
}

let timer;
$('q').oninput = () => { clearTimeout(timer); timer = setTimeout(show, 300); };
window.onhashchange = () => {
  if (shown) {
    const closingOnly = location.hash === back;
    shown = null;
    $('view').close();
    // Now, not on the close event, so that nothing goes on playing.
    $('body').replaceChildren();
    if (closingOnly) return;
  }
  $('q').value = '';
  show();
};
$('view').onclose = () => {
  if ($('view').open) return;
  $('body').replaceChildren();
  if (shown && location.hash === hashFor(shown)) history.replaceState(null, '', back);
  shown = null;
};
show();
"""

PRIVACY = """<!doctype html>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>stor: privacy</title>
<body style="font:16px system-ui,sans-serif;max-width:40rem;margin:auto;padding:1rem">
<h1>Privacy</h1>
<p>stor is a private file archive run by one household for people its operator has invited.</p>
<p>When you sign in with Google, stor receives your email address and uses it only to decide
whether you have access and to which folders. It asks Google for nothing else and does not
keep Google's access token.</p>
<p>stor stores the email addresses of invited people, the folders they may read, and records of
signed-in sessions. Its log records request times and addresses of pages, and the email address
of an account that was refused. It uses cookies only to sign you in and keep you signed in.</p>
<p>Nothing is sold or shared with anyone. Ask the operator to remove your account.</p>
<p><a href="/">Back</a></p>
"""

PAGE_CSP = ("default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; "
            "media-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'")


class Handler(BaseHTTPRequestHandler):
    server_version = "stor"
    sys_version = ""
    timeout = 120

    def log_message(self, fmt, *args):
        pass

    def log_request(self, code="-", size="-"):
        # Never the query string: it carries sign-in codes and file names.
        sys.stderr.write("%s %s %s %s\n" % (time.strftime("%F %T"), self.command,
                                            urllib.parse.urlsplit(self.path).path, getattr(code, "value", code)))

    def reply(self, status, body=b"", ctype="text/plain; charset=utf-8", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def user(self):
        token = self.cookie(SESSION_COOKIE)
        return self.server.users.session(token) if token else None

    @staticmethod
    def set_cookie(name, value, age):
        return ("Set-Cookie", "%s=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Lax" % (name, value, age))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        if url.path == "/":
            return self.reply(200, PAGE.encode(), "text/html; charset=utf-8",
                              [("Content-Security-Policy", PAGE_CSP)])
        if url.path == "/privacy":
            return self.reply(200, PRIVACY.encode(), "text/html; charset=utf-8",
                              [("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")])
        if url.path == "/app.js":
            return self.reply(200, SCRIPT.encode(), "text/javascript; charset=utf-8")
        if url.path == "/auth/start":
            state = secrets.token_urlsafe(24)
            return self.reply(302, headers=[("Location", self.server.google.start_url(state)),
                                            self.set_cookie(STATE_COOKIE, state, 600)])
        if url.path == "/auth/callback":
            return self.callback(q)
        if url.path not in ("/api/list", "/api/search", "/file"):
            return self.reply(404, b"not found")
        who = self.user()
        if not who:
            return self.reply(401, b"sign in")
        folders = who[1]
        if url.path == "/file":
            return self.send_stored(norm(q.get("path", "")), folders, "download" in q)
        if url.path == "/api/list":
            data = self.server.store.list(norm(q.get("path", "")), folders)
        else:
            data = self.server.store.search(q.get("q", ""), folders)
        if data is None:
            return self.reply(404, b"not found")
        self.reply(200, json.dumps(data).encode(), "application/json")

    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path != "/logout":
            return self.reply(404, b"not found")
        token = self.cookie(SESSION_COOKIE)
        if token:
            self.server.users.end_session(token)
        self.reply(303, headers=[("Location", "/"), self.set_cookie(SESSION_COOKIE, "", 0)])

    def callback(self, q):
        # The state must be the one this browser was given, so nobody else can finish a
        # sign-in here on a user's behalf, or a user's on theirs.
        state = self.cookie(STATE_COOKIE)
        if not state or not hmac.compare_digest(state.encode(), q.get("state", "").encode()) or "code" not in q:
            return self.reply(400, b"sign-in expired or was not started here; go back and try again")
        try:
            identity = self.server.google.identity(q["code"])
        except (OSError, ValueError, KeyError) as e:
            sys.stderr.write("sign-in failed: %s\n" % e)
            return self.reply(502, b"sign-in failed")
        token = self.server.users.new_session(identity)
        if token is None:
            sys.stderr.write("refused sign-in for an unlisted account: %s\n" % identity)
            return self.reply(403, b"this account has not been given access")
        self.reply(302, headers=[("Location", "/"), self.set_cookie(SESSION_COOKIE, token, SESSION_DAYS * 86400),
                                 self.set_cookie(STATE_COOKIE, "", 0)])

    def send_stored(self, path, folders, download):
        entry = self.server.store.files.get(path)
        # The same answer for "not there" and "not yours".
        if entry is None or not any(within(path, f) for f in folders):
            return self.reply(404, b"not found")
        b3, size = entry
        name = path.rsplit("/", 1)[-1]
        ctype = INLINE.get(name.rsplit(".", 1)[-1].lower()) if "." in name else None
        if ctype is None:
            download = True
        rng = parse_range(self.headers.get("Range"), size)
        if rng is False:
            return self.reply(416, headers=[("Content-Range", "bytes */%d" % size)])
        start, end = rng or (0, size - 1)
        # Read the first block before committing to a status, so a lost piece is an error
        # and not a short file.
        try:
            first = self.server.store.read(b3, start, min(ATOM, end - start + 1)) if size else b""
        except (IOError, ValueError) as e:
            sys.stderr.write("cannot read %s: %s\n" % (b3, e))
            return self.reply(500, b"the store cannot read this file")
        self.send_response(206 if rng else 200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        if rng:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        self.send_header("Content-Disposition", "%s; filename*=UTF-8''%s" % (
            "attachment" if download else "inline", urllib.parse.quote(name, safe="", errors="replace")))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "private, no-cache")
        # Chrome's PDF viewer will not run under default-src 'none'.
        csp = "frame-ancestors 'self'" if ctype == "application/pdf" else "default-src 'none'; frame-ancestors 'self'"
        self.send_header("Content-Security-Policy", csp)
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            pos, data = start, first
            while pos <= end:
                if not data:
                    raise IOError("short read")
                self.wfile.write(data)
                pos += len(data)
                if pos <= end:
                    data = self.server.store.read(b3, pos, min(ATOM, end - pos + 1))
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except (IOError, ValueError) as e:
            sys.stderr.write("cannot read %s: %s\n" % (b3, e))
            self.close_connection = True


def make_server(out, secret, client, base_url, bind="127.0.0.1", port=8780):
    httpd = ThreadingHTTPServer((bind, port), Handler)
    httpd.users = Users(out, secret)
    httpd.store = Store(out, secret)
    httpd.google = Google(client, base_url.rstrip("/"))
    return httpd


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    for name in ("adduser", "deluser", "users", "serve"):
        p = sp.add_parser(name)
        p.add_argument("--out", required=True)
        p.add_argument("--secret", required=True)
        if name in ("adduser", "deluser"):
            p.add_argument("identity", help="google:EMAIL")
        if name == "adduser":
            g = p.add_mutually_exclusive_group(required=True)
            g.add_argument("--read", nargs="+", metavar="FOLDER", help="folders this user may read")
            g.add_argument("--read-all", action="store_true", help="the whole store")
        if name == "serve":
            p.add_argument("--client", required=True, help="Google OAuth client JSON")
            p.add_argument("--url", required=True, help="the address users type, e.g. https://files.example.org")
            p.add_argument("--bind", default="127.0.0.1")
            p.add_argument("--port", type=int, default=8780)
    a = ap.parse_args()
    secret = load_secret(a.secret, False)

    if a.cmd == "serve":
        with open(a.client) as f:
            client = json.load(f)
        httpd = make_server(a.out, secret, client, a.url, a.bind, a.port)
        print("%d files; listening on %s:%d" % (len(httpd.store.files), a.bind, a.port), flush=True)
        httpd.serve_forever()
        return

    users = Users(a.out, secret)
    if a.cmd == "users":
        for identity, folders in users.listing():
            print(identity, "reads", ", ".join(f or "(everything)" for f in folders))
        return
    provider, _, email = a.identity.partition(":")
    if provider != "google" or "@" not in email:
        sys.exit("identity must look like google:name@example.com")
    identity = "google:" + email.lower()
    if a.cmd == "deluser":
        users.remove(identity)
        return
    folders = [""] if a.read_all else [norm(f) for f in a.read]
    if not a.read_all and "" in folders:
        sys.exit("an empty folder name would grant everything; say --read-all if you mean that")
    store = Store(a.out, secret)
    for f in folders:
        if f not in store.dirs:
            sys.exit("no such folder in the store: %s" % f)
    users.add(identity, folders)


if __name__ == "__main__":
    main()
