#!/usr/bin/python

import datetime
import os
import random
import shlex
import sys
import time

flags = {}

if "--now" in sys.argv:
    flags["now"] = True
    sys.argv.remove("--now")

if len(sys.argv) not in (1, 3):
    print(f"usage: {sys.argv[0]} [--now] [<src> <destdir>]")
    sys.exit(0)

src = "starkville.hopto.org:/stor0/bkup"
dest = "/stor0"
ssh = "ssh -p 23434"
if len(sys.argv) == 3:
    # the port and user for an explicit source come from ~/.ssh/config
    src, dest, ssh = sys.argv[1].rstrip("/"), sys.argv[2], "ssh"

if "now" not in flags.keys() or not flags["now"]:
    time.sleep(random.randint(0, 1800))

cmd = f"rsync -hav -f '- /bkup/local/***' -e '{ssh}' {shlex.quote(src)} {shlex.quote(dest)}"
result = os.popen(cmd).read()

local = os.path.join(dest, "bkup", "local", "")
if not os.path.exists(local):
    os.makedirs(local)
log = open(os.path.join(local, "rsync.log"), "a")

now = datetime.datetime.now()
date_time_str = now.strftime(r"%Y-%m-%d %H:%M:%S")
log.write("=========================\n")
log.write(date_time_str + '\n')
log.write(cmd + '\n')
log.write("-------------------------\n")
log.write(result)

