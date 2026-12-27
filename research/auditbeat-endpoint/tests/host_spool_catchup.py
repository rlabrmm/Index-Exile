#!/usr/bin/env python3
"""Wait until Auditbeat spool has flushed through the trial window (host side)."""
import datetime, glob, hashlib, json, os, sys, time

run_id = sys.argv[1]
marker = sys.argv[2]
window_end = float(sys.argv[3])
timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 60.0
ftoken = 'IXEV4FIM' + hashlib.sha256(run_id.encode()).hexdigest()[:12]
watch_dir = '/usr/local/bin/ixe-fim-control'
fim_paths = {
    watch_dir + '/ixe-fim-positive-' + ftoken + '.txt',
    watch_dir + '/ixe-fim-renamed-' + ftoken + '.txt',
}
deadline = time.time() + timeout
last = {}
while time.time() < deadline:
    files = sorted(glob.glob('/var/spool/ixe/endpoint-*.ndjson'), key=os.path.getmtime, reverse=True)[:2]
    fim_pos = 0
    target_names = {'touch', 'stat', 'mv', 'sha256sum', 'rm'}
    target_seen = set()
    marker_hits = 0
    for p in files:
        try:
            size = os.path.getsize(p)
            with open(p, 'rb') as f:
                f.seek(max(0, size - 6 * 1024 * 1024))
                if f.tell() > 0:
                    f.readline()
                for raw in f:
                    if marker.encode() not in raw and ftoken.encode() not in raw:
                        continue
                    if marker.encode() in raw:
                        marker_hits += 1
                    try:
                        d = json.loads(raw.decode('utf-8'))
                    except Exception:
                        continue
                    ev = d.get('event') or {}
                    proc = d.get('process') or {}
                    mod = ev.get('module')
                    if mod == 'auditd' and ev.get('action') == 'executed' and proc.get('name') in target_names:
                        target_seen.add((d.get('@timestamp'), (d.get('auditd') or {}).get('sequence')))
                    if mod == 'file_integrity' and (d.get('file') or {}).get('path') in fim_paths:
                        fim_pos += 1
        except Exception:
            continue
    frontier = None
    if files:
        p = files[0]
        try:
            with open(p, 'rb') as f:
                size = os.path.getsize(p)
                f.seek(max(0, size - 256 * 1024))
                lines = f.read().decode('utf-8', 'replace').splitlines()
            for ln in reversed(lines):
                if ln.startswith('{'):
                    d = json.loads(ln)
                    ts = (d.get('@timestamp') or '').replace('Z', '+00:00')
                    if ts:
                        frontier = datetime.datetime.fromisoformat(ts).timestamp()
                        last = {'epoch': time.time(), 'spool_max_ts_epoch': frontier,
                                'marker_hits_tail': marker_hits, 'fim_pos_tail': fim_pos,
                                'target_events_tail': len(target_seen)}
                        break
        except Exception:
            pass
    if last.get('spool_max_ts_epoch', 0) >= window_end + 15 and last.get('fim_pos_tail', 0) >= 5:
        print(json.dumps(last))
        sys.exit(0)
    time.sleep(2)
print(json.dumps({'timeout': True, **last}))
sys.exit(2)
