import hashlib
import json
import os
import sys
import time
import urllib.request

HOST = "192.168.1.78"
PORT = 8080
LUA = r"C:\Users\nanyy\Desktop\hamidashi-semi-untethered\lua"
LOG = r"C:\Users\nanyy\Desktop\webkit_lab\exploit_log.md"
WIRE_CAP = 28600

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


def wire_bytes(path):
    with open(path, "r", encoding="utf-8", newline="") as f:
        raw_str = f.read().replace("\r\n", "\n")
    raw = raw_str.encode("utf-8")
    if len(raw) <= WIRE_CAP:
        return raw
    txt = "\n".join(("" if l.lstrip().startswith("--") else l) for l in raw_str.split("\n"))
    if len(txt.encode("utf-8")) > WIRE_CAP:
        txt = "\n".join(l.lstrip() for l in txt.split("\n"))
    out = txt.encode("utf-8")
    if len(out) > WIRE_CAP:
        raise SystemExit("wire cap exceeded: " + path)
    return out


def request(method, path, body=b"", timeout=30):
    req = urllib.request.Request(
        "http://%s:%d%s" % (HOST, PORT, path), data=body, method=method
    )
    req.add_header("Content-Type", "text/plain")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def eval_lua(src, timeout=30):
    return request("POST", "/eval", src.encode("utf-8"), timeout)


def log(line):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def main():
    if "--dry" not in sys.argv:
        st = request("GET", "/status", timeout=5)
        if "n2h HTTP server" not in st:
            raise SystemExit("server not ready")

    files = FILES
    if "--only" in sys.argv:
        only = sys.argv[sys.argv.index("--only") + 1]
        files = [f for f in FILES if f == only]
        if not files:
            raise SystemExit("unknown file: " + only)

    uploaded = []
    for name in files:
        body = wire_bytes(os.path.join(LUA, name))
        digest = hashlib.sha256(body).hexdigest()
        if "--dry" in sys.argv:
            print("DRY %-16s %6d %s" % (name, len(body), digest[:16]))
            continue
        r = request("PUT", "/save?path=" + name, body, timeout=60)
        ok = ("wrote %d bytes" % len(body)) in r
        print("%-4s %-16s %6d %s  resp=%s" % ("OK" if ok else "FAIL", name, len(body), digest[:16], r.strip()))
        if not ok:
            raise SystemExit("upload failed for " + name)
        uploaded.append((name, len(body), digest))

    if "--dry" in sys.argv:
        print("dry run complete")
        return

    # Verify by reading each file back and comparing sizes.
    missing = []
    lua = ["local out = {}"]
    for name, size, _ in uploaded:
        lua.append('do local f=io.open("save:/%s","rb") if not f then out[#out+1]="%s:MISSING" else local s=f:read("*a") f:close() out[#out+1]="%s:"..#s..":"..tostring(s:sub(1,4)) end end' % (name, name, name))
    lua.append('return table.concat(out, " ")')
    res = eval_lua("\n".join(lua), timeout=60)
    print("verify:", res.strip())
    for name, size, _ in uploaded:
        if ("%s:%d:" % (name, size)) not in res:
            missing.append(name)
    if missing:
        print("SIZE MISMATCH:", missing)
    else:
        print("ALL SIZES VERIFIED")

    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    log("")
    log("## %s upload_hamihax_chain" % ts)
    log("HOST %s:%d  files=%d  source=%s" % (HOST, PORT, len(uploaded), LUA))
    for name, size, digest in uploaded:
        log("  %-16s %6d  sha256=%s" % (name, size, digest))
    log("  verify: " + res.strip().replace("\n", " "))
    log("  NOTE: cada /save hace commit (CommitSaveData) en http2.lua; 13 commits pequenos, sin explotar nada aun.")


if __name__ == "__main__":
    main()
