const url = "https://stat.ripe.net/data/bgp-updates/data.json" +
  "?resource=1.1.1.0/24,1.1.1.1/32" +
  "&starttime=2024-06-27T18:45:00&endtime=2024-06-27T19:00:00";

const res = await fetch(url);
if (!res.ok) throw new Error(`Request failed: ${res.status}`);
const { data } = await res.json();

// Networks named in Cloudflare's report
const suspects = [267613, 262504];
const seen = new Set();

for (const u of data.updates) {
  if (u.type !== "A") continue; // announcements only
  const prefix = u.attrs.target_prefix;
  const path = u.attrs.path;
  if (!path.some((asn) => suspects.includes(asn))) continue;

  const key = `${prefix} ${path.join(" ")}`;
  if (seen.has(key)) continue;
  seen.add(key);
  console.log(u.timestamp, prefix, "origin", path.at(-1), "| path", path.join(" "));
}

console.log(`\n${data.updates.length} updates read, ${seen.size} suspicious routes`);