#!/usr/bin/env python3
"""Read-only Auditbeat AUDIT netlink socket drop counter probe (host side).

Run with sudo on the lab host:  python3 tests/host_netlink_state.py
Maps /proc/net/netlink rows to Auditbeat file descriptors and prints JSON;
it performs no configuration or kernel state change.
"""
import glob
import json
import os
import subprocess


def main():
    pid = int(subprocess.check_output(
        "systemctl show -p MainPID --value auditbeat", shell=True, text=True).strip())
    inodes = {}
    for fd in glob.glob(f"/proc/{pid}/fd/*"):
        try:
            target = os.readlink(fd)
            if target.startswith("socket:["):
                inodes[target[8:-1]] = os.path.basename(fd)
        except OSError:
            pass
    rows = []
    for line in open("/proc/net/netlink", encoding="utf-8"):
        parts = line.split()
        if len(parts) >= 10 and parts[9] in inodes:
            rows.append({
                "pid": pid, "fd": inodes[parts[9]], "inode": parts[9],
                "protocol": parts[1], "groups": parts[3],
                "rmem": int(parts[4]), "drops": int(parts[8]),
            })
    lost = subprocess.check_output(
        "auditctl -s | awk '/lost/{print $2}'", shell=True, text=True).strip()
    print(json.dumps({
        "auditbeat_netlink": sorted(rows, key=lambda x: int(x["fd"])),
        "auditctl_lost": lost,
    }, indent=2))


if __name__ == "__main__":
    main()
