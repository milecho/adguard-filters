#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""死域名离线抽检脚本（只报告，不自动修改规则）。

采用国内外各 3 组 DNS 交叉验证，避免单一 DNS 污染或劫持造成误判：
  - 任一 DNS 返回有效 A 记录 -> alive
  - 所有 DNS 均返回 NXDOMAIN / NODATA -> dead（疑似失效）
  - 出现超时或网络错误 -> unknown（不计入 dead）

用法：
  python scripts/check_dead_domains.py --sample 2000
  python scripts/check_dead_domains.py --all --workers 48
"""

import argparse
import os
import random
import re
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FULL_FILE = os.path.join(BASE, "dist", "adguard.txt")
REPORT_DIR = os.path.join(BASE, "reports")

DNS_SERVERS = [
    ("223.5.5.5", "国内-阿里"),
    ("119.29.29.29", "国内-腾讯"),
    ("114.114.114.114", "国内-114"),
    ("1.1.1.1", "国外-Cloudflare"),
    ("8.8.8.8", "国外-Google"),
    ("9.9.9.9", "国外-Quad9"),
]


def build_query(domain):
    tid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return tid, header + qname + struct.pack("!HH", 1, 1)


def skip_name(data, pos):
    while True:
        if pos >= len(data):
            return None
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0:
            return pos + 2
        pos += 1 + length


def parse_response(data, tid):
    if len(data) < 12:
        return None
    rtid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if rtid != tid:
        return None
    rcode = flags & 0x0F
    pos = 12
    for _ in range(qd):
        pos = skip_name(data, pos)
        if pos is None:
            return None
        pos += 4
    has_a = False
    for _ in range(an):
        pos = skip_name(data, pos)
        if pos is None or pos + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ip = ".".join(str(b) for b in rdata)
            if ip not in ("0.0.0.0", "127.0.0.1"):
                has_a = True
    if has_a:
        return "alive"
    if rcode == 3:
        return "nxdomain"
    if rcode == 0:
        return "nodata"
    return "error"


def query_one(domain, server, timeout):
    tid, pkt = build_query(domain)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (server, 53))
        data, _ = sock.recvfrom(4096)
        return parse_response(data, tid) or "timeout"
    except socket.timeout:
        return "timeout"
    except OSError:
        return "error"
    finally:
        sock.close()


def check_domain(domain, timeout):
    results = []
    for server, _label in DNS_SERVERS:
        r = query_one(domain, server, timeout)
        results.append(r)
        if r == "alive":
            return "alive", results
    if all(r in ("nxdomain", "nodata") for r in results):
        return "dead", results
    return "unknown", results


def load_domains(path):
    s = set()
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("||") and not line.startswith("@@"):
                d = line[2:].rstrip("^").split("$")[0].strip().lower()
                if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", d):
                    s.add(d)
    return sorted(s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=2000, help="随机抽检条数（默认 2000）")
    ap.add_argument("--all", action="store_true", help="全量检查（耗时较长）")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--output", default="")
    args = ap.parse_args()

    domains = load_domains(FULL_FILE)
    if not args.all and args.sample > 0 and args.sample < len(domains):
        random.seed(20261227)
        sample = sorted(random.sample(domains, args.sample))
    else:
        sample = domains

    now = datetime.now(timezone(timedelta(hours=8)))
    stamp = now.strftime("%Y%m%d%H%M%S")
    report_path = args.output or os.path.join(REPORT_DIR, "dead-domains-%s.txt" % stamp)
    os.makedirs(os.path.dirname(report_path), exist_ok=True)

    counts = {"alive": 0, "dead": 0, "unknown": 0}
    dead = []
    started = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(check_domain, d, args.timeout): d for d in sample}
        for i, fut in enumerate(as_completed(futs), 1):
            d = futs[fut]
            try:
                status, results = fut.result()
            except Exception:
                status, results = "unknown", ["exception"]
            counts[status] += 1
            if status == "dead":
                dead.append((d, ",".join(results)))
            if i % 500 == 0:
                print("进度 %d/%d alive=%d dead=%d unknown=%d" %
                      (i, len(sample), counts["alive"], counts["dead"], counts["unknown"]), flush=True)

    elapsed = round(time.time() - started, 1)
    lines = [
        "AdGuard Filters 死域名抽检报告",
        "时间: %s" % now.strftime("%Y/%m/%d %H:%M:%S UTC+8"),
        "范围: %s（%d / %d 条）" % (os.path.basename(FULL_FILE), len(sample), len(domains)),
        "DNS: %s" % ", ".join("%s(%s)" % (s, n) for s, n in DNS_SERVERS),
        "判定: 任一 DNS 有 A 记录=alive；全部 NXDOMAIN/NODATA=dead；出现超时/错误=unknown",
        "耗时: %s 秒" % elapsed,
        "结果: alive=%d, dead=%d, unknown=%d, dead占比=%.2f%%" %
        (counts["alive"], counts["dead"], counts["unknown"],
         counts["dead"] / len(sample) * 100 if sample else 0),
        "",
        "疑似失效域名（不自动删除，供人工复核）：",
    ]
    for d, r in sorted(dead):
        lines.append("%s\t%s" % (d, r))
    with open(report_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines[:8]), flush=True)
    print("报告已写入: %s" % report_path, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("## 死域名抽检\n\n" + "\n".join(lines[:8]) +
                    "\n\n完整报告见 Artifact。\n")


if __name__ == "__main__":
    main()
