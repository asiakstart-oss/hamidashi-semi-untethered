import hashlib
import os
import sys

LUA = r"C:\Users\nanyy\Desktop\hamidashi-semi-untethered\lua"
UPLOAD_CAP = 32000
WIRE_CAP = 28600

# Order matters only for logging; all are written before the commit.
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
        raw_str = f.read()
    raw_str = raw_str.replace("\r\n", "\n")
    raw = raw_str.encode("utf-8")
    if len(raw) <= WIRE_CAP:
        return raw, "raw"
    lines = [("" if l.lstrip().startswith("--") else l) for l in raw_str.split("\n")]
    txt = "\n".join(lines)
    if len(txt.encode("utf-8")) > WIRE_CAP:
        txt = "\n".join(l.lstrip() for l in txt.split("\n"))
    out = txt.encode("utf-8")
    return out, "stripped"


def main():
    ok = True
    total = 0
    for name in FILES:
        p = os.path.join(LUA, name)
        with open(p, "r", encoding="utf-8", newline="") as f:
            src = f.read().replace("\r\n", "\n")
        src_len = len(src.encode("utf-8"))
        wire, mode = wire_bytes(p)
        total += len(wire)
        flag = "OK " if (0 < src_len <= UPLOAD_CAP and len(wire) <= WIRE_CAP) else "FAIL"
        if flag == "FAIL":
            ok = False
        print(
            "%s %-16s src=%6d wire=%6d %-9s sha256=%s"
            % (flag, name, src_len, len(wire), mode, hashlib.sha256(wire).hexdigest()[:16])
        )
    print("total wire bytes = %d" % total)
    print("ALL OK" if ok else "PROBLEMS FOUND")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
