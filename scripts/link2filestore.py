#!/usr/bin/python

import re
import os
import sys
import sqlite3

if len(sys.argv) != 3:
    print("usage: link2filestore <bkupdir> <linkdir>")
    sys.exit(0)

bkupdir = sys.argv[1]
linkdir = sys.argv[2]

con = sqlite3.connect(os.path.join(bkupdir, "db"))
cur = con.cursor()

files = cur.execute("select b3sum, relpath from relpaths order by relpath").fetchall()

count = len(files)
missing = []

for file in files:
    count -= 1
    relpath = file[1]
    b3sum = file[0]
    fp = os.path.join(linkdir, relpath)
    if not os.path.exists(fp):
        fstorepath = os.path.join(bkupdir, "files", b3sum[:2], b3sum)
        # a partial copy of the store won't have every file yet
        if not os.path.exists(fstorepath):
            missing.append(file)
            continue
        if not os.path.exists(os.path.dirname(fp)):
            print(f"{count} making {os.path.dirname(fp)}")
            os.makedirs(os.path.dirname(fp))
        os.link(fstorepath, fp)

if missing:
    for b3sum, relpath in missing:
        print(f"missing {b3sum} {relpath}", file=sys.stderr)
    print(f"{len(missing)} of {len(files)} files are not in the store yet", file=sys.stderr)
