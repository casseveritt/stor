import time as _time

import sqlcipher3

NS = 1_000_000_000  # nanoseconds per second


def now_ns() -> int:
    """Current time as Unix nanoseconds (int64). Uses time.time_ns() for exact precision."""
    return _time.time_ns()


class WrongPassphraseError(Exception):
    pass


def open_db(db_path: str, db_key: bytes) -> sqlcipher3.Connection:
    con = sqlcipher3.connect(db_path, check_same_thread=False)
    con.execute(f"PRAGMA key = \"x'{db_key.hex()}'\"")
    try:
        con.execute("SELECT count(*) FROM sqlite_master")
    except sqlcipher3.DatabaseError as e:
        con.close()
        raise WrongPassphraseError("Wrong passphrase or corrupted database") from e
    return con


def init_schema(con: sqlcipher3.Connection) -> None:
    con.execute(
        "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)"
    )
    con.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id           TEXT PRIMARY KEY,
            content_hash TEXT NOT NULL,
            media_type   TEXT NOT NULL,
            size         INTEGER NOT NULL,
            created_at   INTEGER NOT NULL,
            title        TEXT,
            tags         TEXT,
            predecessor  TEXT,
            successor    TEXT,
            deleted      INTEGER NOT NULL DEFAULT 0,
            is_public    INTEGER NOT NULL DEFAULT 0
        )
    """)
    # migration for existing DBs that predate the deleted column
    try:
        con.execute("ALTER TABLE assets ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE assets ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0")
        con.commit()
    except Exception:
        pass
    # recipients table removed: acl/post_acl/tokens etc. now store node_id directly
    con.execute("""
        CREATE TABLE IF NOT EXISTS acl (
            asset_id     TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            PRIMARY KEY (asset_id, recipient_id)
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS tokens (
            id           TEXT PRIMARY KEY,
            recipient_id TEXT,
            expiry       INTEGER NOT NULL,
            revoked      INTEGER NOT NULL DEFAULT 0
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS identity_mappings (
            identity     TEXT PRIMARY KEY,
            recipient_id TEXT NOT NULL
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS sso_states (
            state     TEXT PRIMARY KEY,
            provider  TEXT NOT NULL,
            expiry    INTEGER NOT NULL,
            return_to TEXT NOT NULL DEFAULT ''
        )
    """)
    try:
        con.execute("ALTER TABLE sso_states ADD COLUMN return_to TEXT NOT NULL DEFAULT ''")
        con.commit()
    except Exception:
        pass
    con.execute("""
        CREATE TABLE IF NOT EXISTS posts (
            id             TEXT PRIMARY KEY,
            body           TEXT NOT NULL DEFAULT '',
            created_at     INTEGER NOT NULL,
            tags           TEXT,
            is_public      INTEGER NOT NULL DEFAULT 0,
            deleted        INTEGER NOT NULL DEFAULT 0,
            post_type      TEXT NOT NULL DEFAULT 'post',
            visibility     TEXT NOT NULL DEFAULT 'contacts',
            comment_access TEXT NOT NULL DEFAULT 'contacts'
        )
    """)
    try:
        con.execute("ALTER TABLE posts ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN post_type TEXT NOT NULL DEFAULT 'post'")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN visibility TEXT NOT NULL DEFAULT 'contacts'")
        con.commit()
        # migrate: public posts → 'public', private posts → 'private'
        con.execute("UPDATE posts SET visibility = 'public' WHERE is_public = 1 AND visibility = 'contacts'")
        con.execute("UPDATE posts SET visibility = 'private' WHERE is_public = 0 AND visibility = 'contacts'")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN comment_access TEXT NOT NULL DEFAULT 'contacts'")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN nonce TEXT")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN parent_id TEXT")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN parent_node_id TEXT")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN supersedes TEXT")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN supersedes_node_id TEXT")
        con.commit()
    except Exception:
        pass
    try:
        con.execute("ALTER TABLE posts ADD COLUMN visibility_list_id TEXT")
        con.commit()
    except Exception:
        pass
    con.execute("""
        CREATE TABLE IF NOT EXISTS reply_refs (
            reply_post_id  TEXT NOT NULL,
            reply_node_id  TEXT NOT NULL,
            parent_post_id TEXT NOT NULL,
            received_at    INTEGER NOT NULL,
            PRIMARY KEY (reply_post_id, reply_node_id)
        )
    """)
    con.execute(
        "CREATE INDEX IF NOT EXISTS reply_refs_by_parent ON reply_refs(parent_post_id)"
    )
    con.execute("""
        CREATE TABLE IF NOT EXISTS post_tags (
            post_id TEXT NOT NULL,
            tag     TEXT NOT NULL,
            PRIMARY KEY (post_id, tag)
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS post_assets (
            post_id  TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            PRIMARY KEY (post_id, asset_id)
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS post_acl (
            post_id      TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            PRIMARY KEY (post_id, recipient_id)
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id                  TEXT PRIMARY KEY,
            content_hash        TEXT NOT NULL,
            asset_id            TEXT,
            post_id             TEXT,
            parent_id           TEXT,
            author_recipient_id TEXT,
            body                TEXT NOT NULL,
            created_at          INTEGER NOT NULL,
            predecessor         TEXT,
            successor           TEXT,
            deleted             INTEGER NOT NULL DEFAULT 0
        )
    """)
    # migrate existing DBs: make asset_id nullable, add post_id
    try:
        con.execute("SELECT post_id FROM comments LIMIT 1")
    except Exception:
        con.execute("ALTER TABLE comments RENAME TO _comments_v1")
        con.execute("""
            CREATE TABLE comments (
                id                  TEXT PRIMARY KEY,
                content_hash        TEXT NOT NULL,
                asset_id            TEXT,
                post_id             TEXT,
                parent_id           TEXT,
                author_recipient_id TEXT,
                body                TEXT NOT NULL,
                created_at          INTEGER NOT NULL,
                predecessor         TEXT,
                successor           TEXT,
                deleted             INTEGER NOT NULL DEFAULT 0
            )
        """)
        con.execute("""
            INSERT INTO comments (id, content_hash, asset_id, post_id, parent_id,
                                  author_recipient_id, body, created_at,
                                  predecessor, successor, deleted)
            SELECT id, content_hash, asset_id, NULL, parent_id,
                   author_recipient_id, body, created_at,
                   predecessor, successor, deleted
            FROM _comments_v1
        """)
        con.execute("DROP TABLE _comments_v1")
        con.commit()
    # migrate: add author_identity column for federated comment attribution
    try:
        con.execute("SELECT author_identity FROM comments LIMIT 1")
    except Exception:
        con.execute("ALTER TABLE comments ADD COLUMN author_identity TEXT")
        con.commit()
    con.execute("""
        CREATE TABLE IF NOT EXISTS comment_edit_requests (
            id                     TEXT PRIMARY KEY,
            comment_id             TEXT NOT NULL,
            requester_recipient_id TEXT,
            new_body               TEXT,
            created_at             INTEGER NOT NULL,
            status                 TEXT NOT NULL DEFAULT 'pending'
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS access_log (
            id             TEXT PRIMARY KEY,
            asset_id       TEXT NOT NULL,
            recipient_id   TEXT,
            share_identity TEXT,
            endpoint       TEXT NOT NULL,
            accessed_at    INTEGER NOT NULL
        )
    """)
    con.execute(
        "CREATE INDEX IF NOT EXISTS access_log_asset_idx ON access_log (asset_id, accessed_at DESC)"
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS access_log_recipient_idx ON access_log (recipient_id, accessed_at DESC)"
    )
    con.execute("""
        CREATE TABLE IF NOT EXISTS profile (
            id                INTEGER PRIMARY KEY DEFAULT 1,
            display_name      TEXT,
            photo_content_hash TEXT,
            photo_media_type  TEXT
        )
    """)
    con.execute("INSERT OR IGNORE INTO schema_version VALUES (7)")
    # schema version 9: rename contacts → users, add relationship column
    # Check both tables first to handle partial/failed migration on previous run.
    _contacts_exists = con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='contacts'"
    ).fetchone()
    _users_exists = con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()
    if _contacts_exists:
        # contacts table still exists — need to rename it.
        # If an empty users shell was created by a failed previous run, drop it first.
        if _users_exists:
            con.execute("DROP TABLE users")
        try:
            con.execute("SELECT public_key FROM contacts LIMIT 1")
        except Exception:
            con.execute("ALTER TABLE contacts ADD COLUMN public_key TEXT")
            con.commit()
        con.execute("ALTER TABLE contacts RENAME TO users")
        con.commit()
    elif not _users_exists:
        # Fresh install: create users table directly.
        con.execute("""
            CREATE TABLE users (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                server_url   TEXT NOT NULL UNIQUE,
                name         TEXT,
                handle       TEXT,
                public_key   TEXT,
                relationship TEXT NOT NULL DEFAULT 'contact'
            )
        """)
        con.commit()
    # Add relationship column if missing (upgrade existing users table).
    try:
        con.execute("SELECT relationship FROM users LIMIT 1")
    except Exception:
        con.execute("ALTER TABLE users ADD COLUMN relationship TEXT NOT NULL DEFAULT 'contact'")
        con.commit()
    con.execute("INSERT OR IGNORE INTO schema_version VALUES (9)")

    con.execute("""
        CREATE TABLE IF NOT EXISTS reactions (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id          TEXT NOT NULL,
            comment_id       TEXT NOT NULL DEFAULT '',
            emoji            TEXT NOT NULL,
            reactor_identity TEXT NOT NULL DEFAULT '',
            created_at       INTEGER NOT NULL,
            UNIQUE(post_id, comment_id, emoji, reactor_identity)
        )
    """)
    con.execute("INSERT OR IGNORE INTO schema_version VALUES (8)")
    con.commit()

    # schema version 10: timestamps → int64 nanoseconds
    # Existing values are float seconds (~1.7e9); multiply by 1e9 to convert.
    # The WHERE guard (< 1e12) prevents double-conversion on re-run.
    if not con.execute("SELECT 1 FROM schema_version WHERE version=10").fetchone():
        for _tbl, _col in [
            ("posts",                "created_at"),
            ("assets",               "created_at"),
            ("comments",             "created_at"),
            ("comment_edit_requests","created_at"),
            ("reactions",            "created_at"),
            ("access_log",           "accessed_at"),
            ("tokens",               "expiry"),
            ("sso_states",           "expiry"),
        ]:
            try:
                con.execute(
                    f"UPDATE {_tbl} SET {_col} = CAST({_col} * 1000000000 AS INTEGER)"
                    f" WHERE {_col} < 1000000000000"
                )
            except Exception:
                pass
        con.execute("INSERT OR IGNORE INTO schema_version VALUES (10)")
        con.commit()

    # Add user_id, weight, and node_id to users table
    for _col in ["user_id TEXT", "weight REAL", "node_id TEXT"]:
        try:
            con.execute(f"ALTER TABLE users ADD COLUMN {_col}")
            con.commit()
        except Exception:
            pass
    # node_ids of strangers used to be taken from their own /node reply, so drop
    # any stored ones once; they are looked up again through the registry.
    try:
        con.execute("SELECT node_id_verified FROM users LIMIT 1")
    except Exception:
        con.execute("ALTER TABLE users ADD COLUMN node_id_verified INTEGER NOT NULL DEFAULT 0")
        con.execute("UPDATE users SET node_id = NULL WHERE relationship = 'external'")
        con.commit()
    for _col in ["notif_type TEXT DEFAULT 'mention'", "actor_name TEXT", "emoji TEXT",
                  "post_server TEXT DEFAULT ''", "post_node_id TEXT DEFAULT ''"]:
        try:
            con.execute(f"ALTER TABLE mention_notifications ADD COLUMN {_col}")
            con.commit()
        except Exception:
            pass
    con.execute("""
        CREATE TABLE IF NOT EXISTS mention_notifications (
            id            TEXT PRIMARY KEY,
            post_id       TEXT NOT NULL,
            author_node_id TEXT NOT NULL DEFAULT '',
            author_handle TEXT,
            received_at   INTEGER NOT NULL,
            seen          INTEGER NOT NULL DEFAULT 0,
            notif_type    TEXT DEFAULT 'mention',
            actor_name    TEXT,
            emoji         TEXT,
            post_server   TEXT DEFAULT '',
            post_node_id  TEXT DEFAULT ''
        )
    """)
    # Rename legacy author_server column to author_node_id.
    try:
        con.execute("ALTER TABLE mention_notifications RENAME COLUMN author_server TO author_node_id")
        con.commit()
    except Exception:
        pass
    # Fix old reply notifications that stored parent_post_id instead of reply_post_id.
    # Reverse the hash by checking reply_refs for the parent.
    import hashlib as _hl
    _broken = con.execute(
        "SELECT id, post_id FROM mention_notifications WHERE notif_type='reply' AND (post_node_id IS NULL OR post_node_id='')"
    ).fetchall()
    _fixed = False
    for _nid, _parent_id in _broken:
        _refs = con.execute(
            "SELECT reply_post_id, reply_node_id FROM reply_refs WHERE parent_post_id=?", (_parent_id,)
        ).fetchall()
        for _reply_post_id, _reply_node_id in _refs:
            _expected = _hl.sha256(f"reply:{_parent_id}:{_reply_post_id}".encode()).hexdigest()[:36]
            if _expected == _nid and _reply_node_id:
                con.execute(
                    "UPDATE mention_notifications SET post_id=?, post_node_id=? WHERE id=?",
                    (_reply_post_id, _reply_node_id, _nid)
                )
                _fixed = True
                break
    if _fixed:
        con.commit()
    con.execute("""
        CREATE TABLE IF NOT EXISTS dm_threads (
            thread_id    TEXT PRIMARY KEY,
            peer_node_id TEXT NOT NULL,
            peer_url     TEXT NOT NULL,
            peer_name    TEXT,
            peer_dh_pub  TEXT,
            last_msg_at  INTEGER NOT NULL DEFAULT 0,
            unread_count INTEGER NOT NULL DEFAULT 0
        )
    """)
    # Group DM support: group threads reuse peer_node_id/peer_url/peer_dh_pub to
    # mean "the group's creator" (the relay hub a member exchanges ciphertext
    # with directly), plus these three group-only columns. group_id is NULL for
    # ordinary 1:1 threads.
    for _col in ["group_id TEXT", "group_name TEXT", "group_creator_id TEXT"]:
        try:
            con.execute(f"ALTER TABLE dm_threads ADD COLUMN {_col}")
            con.commit()
        except Exception:
            pass
    # Dedup dm_threads by peer_node_id before enforcing uniqueness — restricted to
    # 1:1 threads (group_id IS NULL), since a user can legitimately have both a
    # 1:1 thread and one or more group threads whose relay hub is the same peer.
    _nid_rows = con.execute(
        "SELECT peer_node_id FROM dm_threads WHERE group_id IS NULL"
        " GROUP BY peer_node_id HAVING COUNT(*) > 1"
    ).fetchall()
    _changed = False
    for (_nid,) in _nid_rows:
        _threads = con.execute(
            "SELECT thread_id FROM dm_threads WHERE peer_node_id = ? AND group_id IS NULL"
            " ORDER BY last_msg_at DESC", (_nid,)
        ).fetchall()
        for (_tid,) in _threads[1:]:
            con.execute("DELETE FROM dm_messages WHERE thread_id = ?", (_tid,))
            con.execute("DELETE FROM dm_threads WHERE thread_id = ?", (_tid,))
        _changed = True
    if _changed:
        con.commit()
    # Replace the old whole-column unique index with partial indexes: at most one
    # 1:1 thread per peer, and at most one thread per group.
    con.execute("DROP INDEX IF EXISTS dm_threads_peer_node_id")
    con.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS dm_threads_peer_node_id
        ON dm_threads(peer_node_id) WHERE group_id IS NULL
    """)
    con.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS dm_threads_group_id
        ON dm_threads(group_id) WHERE group_id IS NOT NULL
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS registry_cache (
            node_id    TEXT PRIMARY KEY,
            record     TEXT NOT NULL,
            cached_at  INTEGER NOT NULL
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS dm_messages (
            id           TEXT PRIMARY KEY,
            thread_id    TEXT NOT NULL,
            direction    TEXT NOT NULL CHECK (direction IN ('in', 'out')),
            body_enc     TEXT NOT NULL,
            created_at   INTEGER NOT NULL,
            delivered_at INTEGER,
            seen_at      INTEGER
        )
    """)
    # sender_node_id attributes a relayed group message to its original author;
    # NULL for 1:1 messages, where `direction` alone already disambiguates.
    try:
        con.execute("ALTER TABLE dm_messages ADD COLUMN sender_node_id TEXT")
        con.commit()
    except Exception:
        pass
    con.execute("""
        CREATE TABLE IF NOT EXISTS group_members (
            group_id       TEXT NOT NULL,
            member_node_id TEXT NOT NULL,
            PRIMARY KEY (group_id, member_node_id)
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS node_lists (
            id           TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            expression   TEXT,
            evaluated_at INTEGER
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS node_list_members (
            list_id  TEXT NOT NULL,
            node_id  TEXT NOT NULL,
            PRIMARY KEY (list_id, node_id)
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS node_list_snapshots (
            hash        TEXT PRIMARY KEY,
            node_ids    TEXT NOT NULL,
            created_at  INTEGER NOT NULL
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS prefs (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    con.commit()

    # Add visibility columns to reply_refs for filtering
    for _col in ["reply_visibility TEXT", "reply_visibility_list_id TEXT"]:
        try:
            con.execute(f"ALTER TABLE reply_refs ADD COLUMN {_col}")
            con.commit()
        except Exception:
            pass

    # Add current_hash column to node_lists if missing
    try:
        con.execute("ALTER TABLE node_lists ADD COLUMN current_hash TEXT")
        con.commit()
    except Exception:
        pass

    # Backfill current_hash for existing named lists
    import hashlib as _hl, json as _json
    def _snap_hash(node_ids):
        return _hl.sha256("\n".join(sorted(set(node_ids))).encode()).hexdigest()
    for (lid,) in con.execute("SELECT id FROM node_lists WHERE current_hash IS NULL").fetchall():
        nids = [r[0] for r in con.execute(
            "SELECT node_id FROM node_list_members WHERE list_id = ?", (lid,)).fetchall()]
        h = _snap_hash(nids)
        con.execute("INSERT OR IGNORE INTO node_list_snapshots (hash, node_ids, created_at) VALUES (?, ?, ?)",
                    (h, _json.dumps(sorted(set(nids))), now_ns()))
        con.execute("UPDATE node_lists SET current_hash = ? WHERE id = ?", (h, lid))
    con.commit()

    # Resolve UUID visibility_list_ids on existing posts to their current_hash
    for (post_id, vlid) in con.execute(
        "SELECT id, visibility_list_id FROM posts WHERE visibility_list_id IS NOT NULL"
    ).fetchall():
        if len(vlid) == 64 and all(c in '0123456789abcdef' for c in vlid):
            continue  # already a content-addressed hash
        row = con.execute("SELECT current_hash FROM node_lists WHERE id = ?", (vlid,)).fetchone()
        if row and row[0]:
            con.execute("UPDATE posts SET visibility_list_id = ? WHERE id = ?", (row[0], post_id))
    con.commit()

    # Purge anonymous reactions — only attributed reactions are kept.
    con.execute("DELETE FROM reactions WHERE reactor_identity IN ('<anon>', '__anon__')")
    con.commit()

    # Migrate reactions: convert public-key reactor_identity to node_id where possible,
    # and delete any reaction whose identity can't be resolved to a known node_id.
    _special_ids = {"", "<anon>", "__anon__"}
    _nid_set = {r[0] for r in con.execute(
        "SELECT node_id FROM users WHERE node_id IS NOT NULL").fetchall()}
    _pub_to_nid = {r[0]: r[1] for r in con.execute(
        "SELECT public_key, node_id FROM users WHERE public_key IS NOT NULL AND node_id IS NOT NULL"
    ).fetchall()}
    _stale_identities = [
        r[0] for r in con.execute("SELECT DISTINCT reactor_identity FROM reactions").fetchall()
        if r[0] not in _special_ids and r[0] not in _nid_set
    ]
    for _rid in _stale_identities:
        if _rid in _pub_to_nid:
            _nid = _pub_to_nid[_rid]
            # Remove pubkey reaction wherever a node_id reaction already covers the same slot.
            con.execute("""
                DELETE FROM reactions WHERE reactor_identity = ?
                AND EXISTS (
                    SELECT 1 FROM reactions r2
                    WHERE r2.post_id = reactions.post_id
                    AND r2.comment_id = reactions.comment_id
                    AND r2.emoji = reactions.emoji
                    AND r2.reactor_identity = ?
                )
            """, (_rid, _nid))
            con.execute(
                "UPDATE reactions SET reactor_identity = ? WHERE reactor_identity = ?",
                (_nid, _rid))
        else:
            con.execute("DELETE FROM reactions WHERE reactor_identity = ?", (_rid,))
    if _stale_identities:
        con.commit()

    # Migrate comments.author_identity from server_url to node_id.
    _url_comments = con.execute("""
        UPDATE comments SET author_identity = (
            SELECT u.node_id FROM users u WHERE u.server_url = comments.author_identity AND u.node_id IS NOT NULL
        )
        WHERE author_identity IS NOT NULL AND author_identity != ''
          AND (
            SELECT u.node_id FROM users u WHERE u.server_url = comments.author_identity AND u.node_id IS NOT NULL
          ) IS NOT NULL
    """).rowcount
    if _url_comments:
        con.execute("""
            UPDATE mention_notifications SET author_node_id = (
                SELECT u.node_id FROM users u WHERE u.server_url = mention_notifications.author_node_id AND u.node_id IS NOT NULL
            )
            WHERE author_node_id != ''
              AND (
                SELECT u.node_id FROM users u WHERE u.server_url = mention_notifications.author_node_id AND u.node_id IS NOT NULL
              ) IS NOT NULL
        """)
        con.commit()

    # Migrate recipients table: replace UUID FK columns with identity (node_id) values, then drop.
    try:
        con.execute("SELECT id FROM recipients LIMIT 1")
    except Exception:
        pass  # already dropped
    else:
        # Check if per-table recipient_id columns have already been renamed to node_id.
        _acl_cols = {r[1] for r in con.execute("PRAGMA table_info(acl)")}
        _rec_col_present = "recipient_id" in _acl_cols

        if _rec_col_present:
            # First, resolve conflicts: if a server_url recipient's node_id already has its own
            # recipient row, merge references into the node_id row and delete the stale URL-keyed row.
            _conflicts = con.execute("""
                SELECT r_url.id, r_nid.id
                FROM recipients r_url
                JOIN users u ON u.server_url = r_url.identity AND u.node_id IS NOT NULL
                JOIN recipients r_nid ON r_nid.identity = u.node_id
            """).fetchall()
            for _url_id, _nid_id in _conflicts:
                for _tbl, _pk_col, _rec_col in [("acl", "asset_id", "recipient_id"),
                                                 ("post_acl", "post_id", "recipient_id")]:
                    con.execute(
                        f"INSERT OR IGNORE INTO {_tbl} ({_pk_col}, {_rec_col}) "
                        f"SELECT {_pk_col}, ? FROM {_tbl} WHERE {_rec_col} = ?",
                        (_nid_id, _url_id))
                    con.execute(f"DELETE FROM {_tbl} WHERE {_rec_col} = ?", (_url_id,))
                for _tbl, _col in [("tokens", "recipient_id"), ("comments", "author_recipient_id"),
                                    ("comment_edit_requests", "requester_recipient_id"),
                                    ("access_log", "recipient_id"), ("identity_mappings", "recipient_id")]:
                    con.execute(f"UPDATE {_tbl} SET {_col} = ? WHERE {_col} = ?", (_nid_id, _url_id))
                con.execute("DELETE FROM recipients WHERE id = ?", (_url_id,))

            # Migrate remaining recipients.identity from server_url to node_id.
            con.execute("""
                UPDATE recipients SET identity = (
                    SELECT u.node_id FROM users u WHERE u.server_url = recipients.identity AND u.node_id IS NOT NULL
                )
                WHERE (
                    SELECT u.node_id FROM users u WHERE u.server_url = recipients.identity AND u.node_id IS NOT NULL
                ) IS NOT NULL
            """)

            # Replace UUID values with the corresponding identity (node_id) in all referencing tables.
            for _tbl, _col in [
                ("acl", "recipient_id"),
                ("post_acl", "recipient_id"),
                ("tokens", "recipient_id"),
                ("access_log", "recipient_id"),
                ("identity_mappings", "recipient_id"),
            ]:
                con.execute(f"""
                    UPDATE {_tbl} SET {_col} = (
                        SELECT r.identity FROM recipients r WHERE r.id = {_tbl}.{_col}
                    )
                    WHERE {_col} IS NOT NULL
                      AND (SELECT r.identity FROM recipients r WHERE r.id = {_tbl}.{_col}) IS NOT NULL
                """)
            for _tbl, _col in [
                ("comments", "author_recipient_id"),
                ("comment_edit_requests", "requester_recipient_id"),
            ]:
                con.execute(f"""
                    UPDATE {_tbl} SET {_col} = (
                        SELECT r.identity FROM recipients r WHERE r.id = {_tbl}.{_col}
                    )
                    WHERE {_col} IS NOT NULL
                      AND (SELECT r.identity FROM recipients r WHERE r.id = {_tbl}.{_col}) IS NOT NULL
                """)

        con.execute("DROP TABLE recipients")
        con.commit()

    # Rename recipient_id → node_id in all tables that store it.
    for _tbl, _old, _new in [
        ("acl", "recipient_id", "node_id"),
        ("post_acl", "recipient_id", "node_id"),
        ("tokens", "recipient_id", "node_id"),
        ("access_log", "recipient_id", "node_id"),
        ("identity_mappings", "recipient_id", "node_id"),
        ("comments", "author_recipient_id", "author_node_id"),
        ("comment_edit_requests", "requester_recipient_id", "requester_node_id"),
    ]:
        try:
            con.execute(f"ALTER TABLE {_tbl} RENAME COLUMN {_old} TO {_new}")
            con.commit()
        except Exception:
            pass  # already renamed or table doesn't exist
