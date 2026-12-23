#!/usr/bin/env python3
"""End-to-end test of storweb.py: a throwaway store, a fake sign-in provider."""
import http.client
import json
import os
import random
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import blake3

import storweb

HERE = os.path.dirname(os.path.abspath(__file__))
EMAILS = {}  # authorization code -> claims


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.send({"access_token": form["code"][0]})

    def do_GET(self):
        self.send(EMAILS[self.headers["Authorization"].split()[1]])


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main():
    tmp = tempfile.mkdtemp()
    files, out, sec = os.path.join(tmp, "files"), os.path.join(tmp, "store"), os.path.join(tmp, "secret")
    rnd = random.Random(1)
    data = {
        "family/photos/a b.jpg": rnd.randbytes(3_000_000),
        "family/notes.txt": b"hello\n",
        "family/page.html": b"<script>alert(1)</script>",
        "private/tax.pdf": rnd.randbytes(5000),
        "familyx/other.txt": b"not family\n",
        "family/empty.txt": b"",
    }
    cat = sqlite3.connect(os.path.join(tmp, "catalog.db"))
    cat.execute("create table relpaths (b3sum TEXT, size INTEGER, relpath TEXT)")
    for rel, body in data.items():
        b3 = blake3.blake3(body).hexdigest()
        path = os.path.join(files, b3[:2], b3)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body)
        cat.execute("insert into relpaths values (?,?,?)", (b3, len(body), rel))
    cat.commit()
    with open(sec, "w") as f:
        f.write(os.urandom(32).hex())
    subprocess.run([sys.executable, os.path.join(HERE, "atomstore.py"), "import", "--catalog",
                    os.path.join(tmp, "catalog.db"), "--files", files, "--out", out, "--secret", sec],
                   check=True, stdout=subprocess.DEVNULL)

    cli = [sys.executable, os.path.join(HERE, "storweb.py")]
    common = ["--out", out, "--secret", sec]
    subprocess.run(cli + ["adduser"] + common + ["google:Kid@example.com", "--read", "family"], check=True)
    for bad in (["--read", ""], ["--read", "/"], ["--read", "nope"]):
        r = subprocess.run(cli + ["adduser"] + common + ["google:x@example.com"] + bad, capture_output=True)
        assert r.returncode != 0, bad

    provider = start(ThreadingHTTPServer(("127.0.0.1", 0), Provider))
    base = "http://127.0.0.1:%d" % provider.server_port
    client = {"web": {"client_id": "id", "client_secret": "s", "auth_uri": base + "/auth",
                      "token_uri": base + "/token", "userinfo_uri": base + "/me"}}
    web = start(storweb.make_server(out, storweb.load_secret(sec, False), client,
                                    "https://stor.test", port=0))

    def req(path, cookie="", method="GET", headers=None):
        c = http.client.HTTPConnection("127.0.0.1", web.server_port, timeout=20)
        h = dict(headers or {})
        if cookie:
            h["Cookie"] = cookie
        c.request(method, path, headers=h)
        r = c.getresponse()
        return r.status, r.headers, r.read()

    def sign_in(code, claims, state=None):
        EMAILS[code] = claims
        st, h, _ = req("/auth/start")
        assert st == 302
        cookie = h["Set-Cookie"].split(";")[0]
        sent = urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["state"][0]
        return req("/auth/callback?code=%s&state=%s" % (code, state or sent), cookie)

    q = urllib.parse.quote
    assert req("/")[0] == 200 and req("/app.js")[0] == 200 and b"email" in req("/privacy")[2]
    for p in ("/api/list", "/api/search?q=a", "/file?path=family/notes.txt"):
        assert req(p)[0] == 401, p
        assert req(p, storweb.SESSION_COOKIE + "=made-up")[0] == 401, p

    kid = {"email": "kid@example.com", "email_verified": True}
    assert sign_in("c1", kid, state="wrong")[0] == 400
    assert req("/auth/callback?code=c1&state=x")[0] == 400  # no state cookie
    assert sign_in("c2", {"email": "stranger@example.com", "email_verified": True})[0] == 403
    assert sign_in("c3", dict(kid, email_verified=False))[0] == 502
    st, h, _ = sign_in("c4", kid)
    assert st == 302
    set_cookie = h.get_all("Set-Cookie")[0]
    assert "HttpOnly" in set_cookie and "Secure" in set_cookie
    me = set_cookie.split(";")[0]

    root = json.loads(req("/api/list", me)[2])
    assert root["dirs"] == ["family"] and root["files"] == [], root
    fam = json.loads(req("/api/list?path=family", me)[2])
    assert fam["dirs"] == ["photos"] and [f["name"] for f in fam["files"]] == ["empty.txt", "notes.txt", "page.html"]
    for p in ("private", "familyx", "family/../private"):
        assert req("/api/list?path=" + q(p), me)[0] == 404, p
    for p in ("private/tax.pdf", "familyx/other.txt", "family/../private/tax.pdf", "nope"):
        assert req("/file?path=" + q(p), me)[0] == 404, p
    linked = json.loads(req("/api/list?path=" + q("family/photos/a b.jpg"), me)[2])
    assert linked["path"] == "family/photos" and linked["open"] == "a b.jpg", linked
    assert req("/api/list?path=private/tax.pdf", me)[0] == 404
    found = [r["path"] for r in json.loads(req("/api/search?q=txt", me)[2])["results"]]
    assert found == ["family/empty.txt", "family/notes.txt"], found
    assert json.loads(req("/api/search?q=tax", me)[2])["results"] == []

    photo = data["family/photos/a b.jpg"]
    url = "/file?path=" + q("family/photos/a b.jpg")
    st, h, body = req(url, me)
    assert st == 200 and body == photo and h["Content-Type"] == "image/jpeg"
    for rng, want in (("bytes=0-0", photo[:1]), ("bytes=1048570-2097160", photo[1048570:2097161]),
                      ("bytes=2999990-", photo[-10:]), ("bytes=-7", photo[-7:])):
        st, h, body = req(url, me, headers={"Range": rng})
        assert st == 206 and body == want, rng
    assert req(url, me, headers={"Range": "bytes=3000000-"})[0] == 416
    st, h, body = req(url, me, method="HEAD")
    assert st == 200 and body == b"" and h["Content-Length"] == "3000000"
    st, h, body = req("/file?path=family/empty.txt", me)
    assert st == 200 and body == b""
    st, h, body = req("/file?path=family/page.html", me)
    assert h["Content-Disposition"].startswith("attachment") and h["Content-Type"] == "application/octet-stream"

    other = sign_in("c5", kid)[1].get_all("Set-Cookie")[0].split(";")[0]
    st, h, _ = req("/logout", me, method="POST")
    assert st == 303 and req("/api/list", me)[0] == 401
    assert req("/api/list", other)[0] == 200
    subprocess.run(cli + ["deluser"] + common + ["google:kid@example.com"], check=True)
    assert req("/api/list", other)[0] == 401
    for f in ("web/web.db",):
        with open(os.path.join(out, f), "rb") as fh:
            assert not fh.read(16).startswith(b"SQLite")
    web.shutdown()
    provider.shutdown()
    print("all storweb checks passed")


if __name__ == "__main__":
    main()
