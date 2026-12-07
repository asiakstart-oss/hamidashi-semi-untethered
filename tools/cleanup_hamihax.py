"""Remove the hamihax chain files from save:/ and commit once.

Usage (server must be running on :8080):
    python tools/cleanup_hamihax.py            # delete files, then commit
    python tools/cleanup_hamihax.py --dry      # only show what would be deleted

This never touches core.lua, inject.iet, inject.lua, http.lua, http2.lua,
save9999.dat, saveg.dat or system.dat (they are protected by http2.lua too).
"""

import sys
import time
import urllib.request

HOST = "192.168.1.78"
PORT = 8080
LOG = r"C:\Users\nanyy\Desktop\webkit_lab\exploit_log.md"

FILES = [
    "s2_rt.lua",
    "s2_prim.lua",
    "s2_fshlp.lua",
    "s2_fs.lua",
    "s2_wave.lua",
    "s2_race.lua",
    "s2_scan.lua",
    "s2_promote.lua",
    "s2_kh_ro.lua",
    "s2_kaihen.lua",
    "s2_main.lua",
    "exploita2.lua",
    "inject2.lua",
]


def request(method, path, body=b"", timeout=30):
    req = urllib.request.Request(
        "http://%s:%d%s" % (HOST, PORT, path), data=body, method=method
    )
    req.add_header("Content-Type", "text/plain")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def main():
    dry = "--dry" in sys.argv
    for name in FILES:
        if dry:
            print("DRY delete save:/" + name)
            continue
        try:
            r = request("DELETE", "/delete?path=" + name)
            print("%-16s %s" % (name, r.strip()))
        except Exception as e:
            print("%-16s ERR %s" % (name, e))

    if dry:
        return

    commit = (
        'local N=_G.n2h\n'
        'local s="save\\0"\n'
        'local p=N.str_addr(s)+0x18\n'
        'local r=N.call_deep(N.sdk_base+0x1bcee0, p,0,0,0,0)\n'
        'return string.format("commit_rc=0x%x", r or -1)'
    )
    try:
        print("commit:", request("POST", "/eval", commit.encode(), timeout=60).strip())
    except Exception as e:
        print("commit ERR", e)

    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("\n## %s cleanup_hamihax (deleted %d files + commit)\n" % (ts, len(FILES)))


if __name__ == "__main__":
    main()
