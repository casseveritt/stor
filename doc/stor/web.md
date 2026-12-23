# Web interface

`scripts/storweb.py` serves an atom store to browsers: browse folders, search
names and paths, view, and download. In the viewer, the arrow keys or buttons, or a swipe across a photo, move to
the previous and next viewable file in the list. It is read-only; upload is not built. It
runs on the node, because it needs the master secret. It reads the store
directly, so it needs no FUSE mount.

## Access

- Users sign in with Google. Only accounts added with `adduser` get a session,
  and each sees only its granted folders. A folder above a grant shows just the
  way down to it.
- A session lasts 30 days, or until sign-out or `deluser`.
- Users, grants and hashed session tokens are in `STORE/web/web.db`, encrypted
  with a key derived from the master secret.
- The server holds the key to the whole store. Folder grants are enforced by this
  program, so a serious bug in it could expose everything.
- Browsers display only images, video, audio, PDF and plain text. Everything else,
  including HTML and SVG, is sent as a download, so a stored file cannot run
  script as the signed-in user.

## Google credentials (once)

1. In the Google Cloud console, create a project.
2. Set up the OAuth consent screen: external audience, only the `openid` and
   `email` scopes, and publish it (or list each user as a test user). If the
   form asks for links, the home page is `https://HOST[:PORT]/`, the privacy
   policy is `/privacy` on the same site, and the authorized domain is the
   registered domain. Add no logo, which would need Google's review.
3. Create credentials, "OAuth client ID", type "Web application", with the
   redirect URI `https://HOST[:PORT]/auth/callback`.
4. Download the client JSON to the node and `chmod 600` it. Do not commit it.

## Running

    storweb.py adduser --out STORE --secret F google:name@example.com --read family photos/2020
    storweb.py adduser --out STORE --secret F google:me@example.com --read-all
    storweb.py users   --out STORE --secret F
    storweb.py serve   --out STORE --secret F --client client.json --url https://HOST[:PORT]

`serve` listens on 127.0.0.1:8780 (`--bind`, `--port`) and speaks plain HTTP, so
it needs a reverse proxy that terminates HTTPS. With Caddy:

    HOST {
        reverse_proxy 127.0.0.1:8780
    }

A Caddy running in a container cannot reach the host's 127.0.0.1; bind to an
address the container can reach, and keep that port closed to the network.

Use a hostname of its own. Browsers send cookies to every port of a hostname, so
other services sharing the name would receive the session cookie.

## Limits

- The file tree is read at start; restart after an import.
- All reads go through one thread, so simultaneous downloads share one core.
- No thumbnails, no file dates, no search of file contents.

## Test

    python test_storweb.py

A throwaway store and a fake sign-in provider; it has not been run against
Google.
