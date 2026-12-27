"""Read app-scoped btool savedsearches list on stdin; output review leads only."""
import hashlib
import re
import sys

print("id,types,selectors,flags")
for line in sys.stdin:
    if line.startswith("["):
        stanza = line.strip()
    if not line.startswith("search = "):
        continue
    spl = line[9:].strip()
    if not re.search(r"(?i)\bauditd\b|\x60linux_auditd\x60", spl):
        continue
    identifier = hashlib.sha256(stanza.encode()).hexdigest()[:12]
    types = sorted(set(re.findall(r'\btype\s*=\s*"?([A-Z_0-9]+)', spl)))
    first = re.sub(r'"(?:\\.|[^"\\])*"', '""', spl.split("|")[0])
    keys = sorted(set(re.findall(r"(?i)\b([a-z]\w*)\s*(?:!?=|\s+IN\s*\()", first)))
    flags = [word for word in ("transaction", "join", "append", "stats", "lookup", "rex", "eval", "streamstats", "eventstats") if re.search(r"(?i)\|\s*" + word + r"\b", spl)]
    print(",".join([identifier, "+".join(types), "+".join(keys), "+".join(flags)]))
