#!/usr/bin/env python3
# Makes the compact table of look-alike letters from Unicode's confusables.txt.
# Usage: python3 -I scripts/look_alikes.py confusables.txt OUT (crates/arg-core/data/README.md)
import sys, unicodedata as ud

def plain(s):
    """NFKD, without marks, lower case."""
    s = ud.normalize("NFKD", s)
    s = "".join(c for c in s if not ud.category(c).startswith("M"))
    return s.lower()

rows, skipped = {}, 0
for line in open(sys.argv[1], encoding="utf-8-sig"):
    line = line.split("#")[0].strip()
    if not line:
        continue
    src, dst, _ = [f.strip() for f in line.split(";")]
    if " " in src:
        continue
    c = chr(int(src, 16))
    target = plain("".join(chr(int(x, 16)) for x in dst.split()))
    if not (len(target) == 1 and target.isascii() and target.isalnum()):
        continue
    # A host name holds only lower-case letters, letters without case, and digits (UTS 46).
    if ud.category(c) not in ("Ll", "Lo", "Lm", "Nd", "Nl", "No"):
        skipped += 1
        continue
    # What NFKD already turns into the same letter needs no row.
    if plain(c) == target:
        continue
    if ud.normalize("NFKC", c).casefold() != c:
        skipped += 1
        continue
    rows.setdefault(target, []).append(c)
n = sum(len(v) for v in rows.values())
with open(sys.argv[2], "w", encoding="utf-8") as f:
    for t in sorted(rows):
        f.write(t + " " + " ".join("%04X" % ord(c) for c in sorted(rows[t])) + "\n")
print(n, "characters for", len(rows), "targets;", skipped, "left out; unicodedata", ud.unidata_version)
for t in sorted(rows):
    print(t, "".join(sorted(rows[t]))[:100])
