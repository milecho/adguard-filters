#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AdGuard 去广告合并规则生成器（精简版）。

流程：拉取 sources.json 中的上游规则 -> 提取域名 -> 合并去重 -> 父子域名折叠
      -> 白名单放行 -> 国内域名判定（Lite 版）-> 输出 AdGuard 语法规则文件。

仅使用 Python 标准库，可在本地与 GitHub Actions 直接运行。
参考布局：https://github.com/217heidai/adblockfilters
参考订阅逻辑：https://github.com/TG-Twilight/AWAvenue-Ads-Rule
"""

import json
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta

BASE = os.path.dirname(os.path.abspath(__file__))
SOURCES_FILE = os.path.join(BASE, "sources.json")
RULES_DIR = os.path.join(BASE, "rules")
OUT_DIR = os.path.join(BASE, "dist")
WHITE_FILE = os.path.join(RULES_DIR, "white.txt")
CHINA_FILE = os.path.join(RULES_DIR, "china.txt")

HOMEPAGE = "https://github.com/milecho/adguard-filters"
RAW_BASE = "https://raw.githubusercontent.com/milecho/adguard-filters/main"
UA = "Mozilla/5.0 (compatible; AdGuardFilters/1.0)"

# 域名合法性：含点、无通配、无路径、长度合理
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def log(msg):
    print(msg, flush=True)


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "ignore")


def valid_domain(d):
    if not d or len(d) < 4 or "." not in d:
        return None
    d = d.strip().lower().rstrip(".")
    if "*" in d or "/" in d or "$" in d or "^" in d or "%" in d or "_" in d:
        return None
    # 去掉 http(s):// 前缀
    if d.startswith("http://"):
        d = d[7:]
    elif d.startswith("https://"):
        d = d[8:]
    if d.startswith("~") or d.startswith(".") or d.startswith("-"):
        d = d[1:]
    if "/" in d:
        d = d.split("/", 1)[0]
    # 排除纯 IP（IPv4/IPv6），只保留域名
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", d):
        return None
    if ":" in d:
        return None
    if not DOMAIN_RE.match(d):
        return None
    # 顶级域（最后一段）必须是字母，排除 0.0.0 这类伪域名
    if not re.match(r"^[A-Za-z]{2,}$", d.rsplit(".", 1)[-1]):
        return None
    return d


def extract_domains(text, src_type):
    """返回 (block:set, unblock:set)。"""
    block, unblock = set(), set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if src_type == "host":
            # 0.0.0.0 example.com / 127.0.0.1 example.com
            line = line.replace("\t", " ")
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if not (line.startswith("0.0.0.0") or line.startswith("127.0.0.1")):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            dom = valid_domain(parts[-1])
            if dom and dom not in {"localhost", "localhost.localdomain", "local"}:
                block.add(dom)
            continue

        # filter / dns 共用 AdGuard 语法解析
        if line.startswith("!") or line.startswith("[") or line.startswith("#"):
            continue
        if line.startswith("##") or line.startswith("#%#") or line.startswith("###"):
            continue
        if re.match(r"^/.*/$", line):  # 正则规则跳过
            continue

        unblocking = line.startswith("@@")
        body = line[2:] if unblocking else line

        dom = None
        # ||example.com^  或  ||example.com^$option
        m = re.match(r"^\|\|([^\^/\*]+)\^", body)
        if m:
            dom = m.group(1)
        else:
            # ||example.com （无 ^）
            m = re.match(r"^\|\|([^\^/\*]+)$", body)
            if m:
                dom = m.group(1)
            else:
                # example.com^
                m = re.match(r"^([^\^/\*\|]+)\^$", body)
                if m:
                    dom = m.group(1)
                else:
                    # 通配域名行 *.example.com（OISD domainswild 等）
                    # 语义等价于 ||example.com^（匹配域名本身及所有子域）
                    if body.startswith("*."):
                        dom = body[2:]
                    # 纯域名行（filter 源常见）
                    elif "." in body and re.match(r"^[A-Za-z0-9.-]+$", body):
                        dom = body
        dom = valid_domain(dom) if dom else None
        if dom:
            (unblock if unblocking else block).add(dom)
    return block, unblock


def fold_parents(domains):
    """若父域已被拦截，去掉其所有子域（参考 adblockfilters.repetition）。"""
    s = set(domains)
    out = []
    for d in s:
        labels = d.split(".")
        covered = False
        for i in range(1, len(labels)):
            if ".".join(labels[i:]) in s:
                covered = True
                break
        if not covered:
            out.append(d)
    return sorted(out)


def load_whitelist():
    white = set()
    if not os.path.exists(WHITE_FILE):
        # 白名单缺失时，从参考项目公开数据下载并缓存到 rules/white.txt
        url = "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/white.txt"
        log("白名单缺失，从参考项目下载：%s" % url)
        try:
            text = fetch(url)
            os.makedirs(RULES_DIR, exist_ok=True)
            with open(WHITE_FILE, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        except Exception as e:
            log("下载白名单失败：%s" % e, file=sys.stderr)
    if os.path.exists(WHITE_FILE):
        with open(WHITE_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                d = valid_domain(line)
                if d:
                    white.add(d)
    return white


def load_china():
    china = set()
    if not os.path.exists(CHINA_FILE):
        # 国内域名清单缺失时，从参考项目公开数据下载并缓存到 rules/china.txt
        url = "https://github.com/217heidai/adblockfilters/releases/download/domain/china.txt"
        log("国内域名清单缺失，从参考项目下载：%s" % url)
        try:
            text = fetch(url)
            os.makedirs(RULES_DIR, exist_ok=True)
            with open(CHINA_FILE, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        except Exception as e:
            log("下载国内域名清单失败：%s" % e, file=sys.stderr)
    if os.path.exists(CHINA_FILE):
        with open(CHINA_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    china.add(line.lower())
    return china


def is_china_domain(domain, china_set):
    """域名自身或其任一父域在 china 清单中即判为国内域名。"""
    labels = domain.split(".")
    for i in range(len(labels)):
        if ".".join(labels[i:]) in china_set:
            return True
    return False


def write_rule_file(path, title, desc, block_list, unblock_list, source_names):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tz = timezone(timedelta(hours=8))
    now = datetime.now(tz)
    version = now.strftime("%Y%m%d%H%M%S")
    timestr = now.strftime("%Y/%m/%d %H:%M:%S")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("!\n")
        f.write("! Title: %s\n" % title)
        f.write("! Description: %s\n" % desc)
        f.write("! Homepage: %s\n" % HOMEPAGE)
        f.write("! Source: %s/dist/%s\n" % (RAW_BASE, os.path.basename(path)))
        f.write("! Version: %s\n" % version)
        f.write("! Last modified: %s\n" % timestr)
        f.write("! Blocked domains: %d\n" % len(block_list))
        f.write("! Unblocked domains: %d\n" % len(unblock_list))
        f.write("!\n")
        for d in block_list:
            f.write("||%s^\n" % d)
        for d in unblock_list:
            f.write("@@||%s^\n" % d)
    log("写出 %s：拦截 %d，放行 %d" % (path, len(block_list), len(unblock_list)))


def write_clash_yaml(path, title, block_list, source_names):
    """输出 Clash/Mihomo rule-set YAML（domain 类型），供 mihomo 转换为 .mrs。"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tz = timezone(timedelta(hours=8))
    now = datetime.now(tz)
    timestr = now.strftime("%Y/%m/%d %H:%M:%S")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("#Title: %s\n" % title)
        f.write("#--------------------------------------\n")
        f.write("#Total lines: %d\n" % len(block_list))
        f.write("#Update time: %s UTC+8\n" % timestr)
        f.write("#Homepage: %s\n" % HOMEPAGE)
        f.write("#License: https://github.com/milecho/adguard-filters/blob/main/LICENSE\n")
        f.write("\n")
        f.write("payload:\n")
        for d in block_list:
            f.write("  - '%s'\n" % d)
    log("写出 %s：%d 条域名" % (path, len(block_list)))


def main():
    with open(SOURCES_FILE, encoding="utf-8") as f:
        cfg = json.load(f)
    sources = cfg["sources"]

    failed = []
    block_all, unblock_all = set(), set()

    def work(src):
        text = fetch(src["url"])
        return src, extract_domains(text, src["type"])

    with ThreadPoolExecutor(max_workers=8) as pool:
        future_map = {pool.submit(work, s): s for s in sources}
        for fut in as_completed(future_map):
            src = future_map[fut]
            try:
                _, (b, u) = fut.result()
                block_all |= b
                unblock_all |= u
                log("[OK] %-32s block=%d unblock=%d" % (src["name"], len(b), len(u)))
            except Exception as e:
                failed.append(src["name"])
                log("[FAIL] %s: %s" % (src["name"], e), file=sys.stderr)

    if failed:
        log("警告：%d 个源下载失败：%s" % (len(failed), ", ".join(failed)))
    if not block_all:
        log("错误：未获取到任何规则，终止。", file=sys.stderr)
        sys.exit(1)

    white = load_whitelist()
    china = load_china()

    # 白名单：从拦截移除，并确保放行
    block_all -= white
    unblock_all |= white

    # 放行优先：拦截列表中剔除被放行的域名或其父域
    unblock_folded = set(fold_parents(unblock_all))
    block_list = []
    for d in fold_parents(block_all):
        labels = d.split(".")
        if any(".".join(labels[i:]) in unblock_folded for i in range(len(labels))):
            continue
        block_list.append(d)
    unblock_list = sorted(unblock_folded)

    # Lite 版：仅保留国内域名
    block_lite = [d for d in block_list if is_china_domain(d, china)]
    unblock_lite = [d for d in unblock_list if is_china_domain(d, china)]

    source_names = "、".join(s["name"] for s in sources)

    write_rule_file(
        os.path.join(OUT_DIR, "adguard.txt"),
        "AdGuard Filters",
        "适用于 AdGuard、AdGuard Home、AdGuard DNS 的去广告合并规则，定时更新。规则源：%s。" % source_names,
        block_list, unblock_list, source_names,
    )
    write_rule_file(
        os.path.join(OUT_DIR, "adguard-lite.txt"),
        "AdGuard Filters Lite",
        "适用于 AdGuard、AdGuard Home、AdGuard DNS 的去广告合并规则（Lite 版仅拦截国内域名），定时更新。规则源：%s。" % source_names,
        block_lite, unblock_lite, source_names,
    )

    # Clash/Mihomo rule-set YAML（供工作流转换为 .mrs）
    write_clash_yaml(
        os.path.join(OUT_DIR, "adguard-clash.yaml"),
        "AdGuard Filters", block_list, source_names,
    )
    write_clash_yaml(
        os.path.join(OUT_DIR, "adguard-lite-clash.yaml"),
        "AdGuard Filters Lite", block_lite, source_names,
    )

    log("\n完成：完整版 %d 条 / Lite 版 %d 条；国内域名清单 %d 条；白名单 %d 条。" %
        (len(block_list), len(block_lite), len(china), len(white)))


if __name__ == "__main__":
    main()
