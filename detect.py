import os
import urllib.request
import bgpkit

PREFIXES = {"1.1.1.0/24", "1.1.1.1/32"}
BASE = "https://data.ris.ripe.net/rrc15/2024.06/"

def fetch(filename):
    name = "rrc15-" + filename
    if not os.path.exists(name):
        print("Downloading", filename)
        urllib.request.urlretrieve(BASE + filename, name)
    return name

def links(path):
    return set((a, b) for a, b in zip(path, path[1:]) if a != b)

known = set()
baseline_routes = 0
snapshot = fetch("bview.20240627.1600.gz")
for e in bgpkit.Parser(url=snapshot, filters={"prefix": "1.1.1.0/24"}):
    path = (e.as_path or "").split()
    known |= links(path)
    baseline_routes += 1

leak_in_baseline = any("262504" in link for link in known)

seen = set()
for e in bgpkit.Parser(url=fetch("updates.20240627.1850.gz")):
    if e.elem_type != "A" or e.prefix not in PREFIXES:
        continue
    path = (e.as_path or "").split()
    new = links(path) - known
    if new and tuple(path) not in seen:
        seen.add(tuple(path))
        print(e.prefix, " ".join(path), "| new links:", sorted(new))

print(f"\nbaseline routes: {baseline_routes}, flagged: {len(seen)}")
print("262504 in baseline:", leak_in_baseline)