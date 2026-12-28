import bgpkit

SUSPECTS = {"267613", "262504"}  # named in Cloudflare's report
PREFIXES = {"1.1.1.0/24", "1.1.1.1/32"}
seen = set()

for collector in ["rrc00", "rrc15"]:
    total = 0
    for e in bgpkit.Parser(url=f"{collector}-20240627-1850.gz"):
        total += 1
        if e.elem_type != "A" or e.prefix not in PREFIXES:
            continue
        path = (e.as_path or "").split()
        if not SUSPECTS.intersection(path):
            continue
        key = (e.prefix, tuple(path))
        if key not in seen:
            seen.add(key)
            print(collector, e.prefix, "origin", path[-1], "| path", " ".join(path))
    print(collector, "entries read:", total)

print(f"\n{len(seen)} suspicious routes")