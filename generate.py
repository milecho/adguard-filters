#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AdGuard 去广告合并规则生成器（分层 + 语义守恒版）。

流程：
  1. 按 sources.json 的 tier 分组拉取上游规则 -> 按选项语义分流 -> 应用 $badfilter 撤销
  2. 合并去重 -> 父子域折叠 -> 公共基础设施保护 -> 白名单/放行优先级裁决
  3. 输出通用基线、国内 Lite、激进补充、完整版、纯广告五档（txt + Clash YAML）
  4. 记录源哈希/停更巡检、变更摘要与构建判重信息

规则优先级（依据 AdGuard Home 官方 DNS 过滤语法）：
  本地白名单 @@||d^$important > 上游 $important 拦截/放行 > 普通放行 @@||d^ > 普通拦截 ||d^

仅使用 Python 标准库，可在本地与 GitHub Actions 直接运行。
参考布局：https://github.com/217heidai/adblockfilters
参考订阅逻辑：https://github.com/TG-Twilight/AWAvenue-Ads-Rule
"""

import hashlib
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
CHINA_CUSTOM_FILE = os.path.join(RULES_DIR, "china-custom.txt")
INFRA_FILE = os.path.join(RULES_DIR, "infra.txt")
MANIFEST_FILE = os.path.join(RULES_DIR, "source_manifest.json")
CHINA_URL = "https://github.com/217heidai/adblockfilters/releases/download/domain/china.txt"

HOMEPAGE = "https://github.com/milecho/adguard-filters"
RAW_BASE = "https://raw.githubusercontent.com/milecho/adguard-filters/main"
UA = "Mozilla/5.0 (compatible; AdGuardFilters/1.0)"

# 域名合法性：含点、无通配、无路径、长度合理
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.[A-Za-z0-9-]{1,63}(?<!-))+$"
)

# AdGuard Home DNS 层仅支持官方文档列出的修饰符（如 important、denyallow、client、dnstype）。
# 含浏览器限定选项的规则若被扁平化为 ||domain^，会把「仅第三方/特定资源类型」放大为无条件拦截，
# 因此生成阶段跳过这些规则；denyallow 会缩小匹配范围，扁平化同样会扩大拦截，一并跳过。
SKIP_OPTION_MARKERS = (
    "third-party", "-party", "script", "stylesheet", "image", "font", "media",
    "xmlhttprequest", "subdocument", "websocket", "popup", "generichide",
    "elementhide", "denyallow", "domain=", "url=", "csp=", "replace=",
)

# $denyallow 收窄整域放行时的保守上限（避免单条规则过长）
DENYALLOW_MAX_ITEMS = 20
DENYALLOW_MAX_CHARS = 800


def log(msg, file=sys.stdout):
    print(msg, file=file, flush=True)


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
    if d.startswith("http://"):
        d = d[7:]
    elif d.startswith("https://"):
        d = d[8:]
    if d.startswith("~") or d.startswith(".") or d.startswith("-"):
        d = d[1:]
    if "/" in d:
        d = d.split("/", 1)[0]
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", d):
        return None
    if ":" in d:
        return None
    if not DOMAIN_RE.match(d):
        return None
    if not re.match(r"^[A-Za-z]{2,}$", d.rsplit(".", 1)[-1]):
        return None
    return d


def rule_options(line):
    """返回规则 $ 之后的选项字符串（小写）。"""
    if "$" not in line:
        return ""
    return line.split("$", 1)[1].lower()


def has_unsupported_option(line):
    """判断规则是否含 DNS 层无法表达、扁平化会扩大拦截的选项。"""
    opts = rule_options(line)
    return any(marker in opts for marker in SKIP_OPTION_MARKERS)


def strip_option(line, name):
    """从规则中移除指定修饰符（用于解析 $badfilter 指向的基础规则）。"""
    body, sep, opts = line.partition("$")
    if not sep:
        return line
    parts = [p.strip() for p in opts.split(",") if p.strip().lower() != name]
    return body + ("$" + ",".join(parts) if parts else "")


def parse_rule_domain(body):
    """从 Adblock 规则主体提取域名字符串。"""
    m = re.match(r"^\|\|([^\^/\*]+)\^", body)
    if m:
        return m.group(1)
    m = re.match(r"^\|\|([^\^/\*]+)$", body)
    if m:
        return m.group(1)
    m = re.match(r"^([^\^/\*\|]+)\^$", body)
    if m:
        return m.group(1)
    if body.startswith("*."):
        return body[2:]
    if "." in body and re.match(r"^[A-Za-z0-9.-]+$", body):
        return body
    return None


def extract_domains(text, src_type):
    """返回 (block, unblock, imp_block, imp_unblock)。

    imp_* 为带 $important 的规则，保留跨订阅优先级；
    带 $badfilter 的规则不产生拦截，而是撤销其指向的基础规则。
    """
    block, unblock = set(), set()
    imp_block, imp_unblock = set(), set()
    bad_patterns = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if src_type == "host":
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

        if line.startswith(("!", "[", "#", "##", "#%#", "###")):
            continue
        if re.match(r"^/.*/$", line):
            continue

        unblocking = line.startswith("@@")
        body = line[2:] if unblocking else line
        opts = rule_options(body)

        if "badfilter" in opts.split(","):
            bad_patterns.append(strip_option(body, "badfilter"))
            continue
        if has_unsupported_option(body):
            continue

        dom = valid_domain(parse_rule_domain(body))
        if not dom:
            continue
        important = "important" in opts.split(",")
        if unblocking:
            (imp_unblock if important else unblock).add(dom)
        else:
            (imp_block if important else block).add(dom)

    # 应用 $badfilter：撤销被上游明确作废的规则，避免幽灵拦截
    for pat in bad_patterns:
        p_unblock = pat.startswith("@@")
        p_body = pat[2:] if p_unblock else pat
        if has_unsupported_option(p_body):
            continue
        d = valid_domain(parse_rule_domain(p_body))
        if not d:
            continue
        if p_unblock:
            unblock.discard(d)
            imp_unblock.discard(d)
        else:
            block.discard(d)
            imp_block.discard(d)

    return block, unblock, imp_block, imp_unblock


def is_covered(domain, domain_set):
    """domain 自身或其任一父域在 domain_set 中。"""
    labels = domain.split(".")
    return any(".".join(labels[i:]) in domain_set for i in range(len(labels)))


def fold_parents(domains):
    """若父域已被拦截，去掉其所有子域。"""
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


def load_lines(path, use_valid_domain=True):
    """读取一行一个域名的清单，跳过空行与 # 注释。"""
    result = set()
    if not os.path.exists(path):
        return result
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            d = valid_domain(line) if use_valid_domain else line.lower()
            if d:
                result.add(d)
    return result


def load_whitelist():
    white = load_lines(WHITE_FILE)
    if not white and not os.path.exists(WHITE_FILE):
        url = "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/white.txt"
        log("白名单缺失，从参考项目下载：%s" % url)
        try:
            text = fetch(url)
            os.makedirs(RULES_DIR, exist_ok=True)
            with open(WHITE_FILE, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            white = load_lines(WHITE_FILE)
        except Exception as e:
            log("下载白名单失败：%s" % e, file=sys.stderr)
    return white


def load_china():
    """每次构建拉取上游国内域名清单并回写 rules/china.txt；失败回退本地快照。
    最终集合 = 上游快照 ∪ rules/china-custom.txt（本地补充，不被覆盖）。
    """
    china = set()
    ok = False
    for attempt in range(2):
        try:
            text = fetch(CHINA_URL, timeout=60)
            entries = sorted({d.strip().lower() for d in text.splitlines() if d.strip()})
            if len(entries) < 5000:
                raise ValueError("条目数异常偏少：%d" % len(entries))
            os.makedirs(RULES_DIR, exist_ok=True)
            with open(CHINA_FILE, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(entries) + "\n")
            china.update(entries)
            ok = True
            log("[OK] 国内域名清单已自动更新：%d 条（上游）" % len(entries))
            break
        except Exception as e:
            log("[WARN] 第 %d 次拉取国内域名清单失败：%s" % (attempt + 1, e), file=sys.stderr)
    if not ok:
        log("[WARN] 回退本地 rules/china.txt 快照", file=sys.stderr)
    china |= load_lines(CHINA_FILE, use_valid_domain=False)
    custom = load_lines(CHINA_CUSTOM_FILE)
    china |= custom
    if len(china) < 9000:
        log("[WARN] 国内域名清单条目数异常：%d（预期 ≥9000）" % len(china), file=sys.stderr)
    log("国内域名清单合计 %d 条（本地补充 %d 条）" % (len(china), len(custom)))
    return china


def load_infra():
    """读取禁止整域拦截的主域保护名单（公共基础设施 + 常用大厂主域）。"""
    infra = load_lines(INFRA_FILE)
    log("禁止整域拦截的保护名单：%d 条" % len(infra))
    return infra


def is_china_domain(domain, china_set):
    return is_covered(domain, china_set)


def build_sets(block_raw, unblock_raw, white, protected,
               imp_block_raw=None, imp_unblock_raw=None):
    """按官方优先级裁决并收窄宽泛放行。

    返回 (block_list, unblock_list, imp_block_list, denyallow_map, white_list)：
      - block_list: 普通拦截 ||d^
      - unblock_list: 普通放行 @@||d^（不含本地白名单与 denyallow 收窄项）
      - imp_block_list: 重要拦截 ||d^$important
      - denyallow_map: {主域: [被排除子域]} -> @@||主域^$denyallow=...
      - white_list: 本地白名单 @@||d^$important
    """
    white = set(white)
    protected = set(protected)
    iu = set(imp_unblock_raw or set()) - white
    ib = set(imp_block_raw or set()) - white - protected - iu

    u_all = set(unblock_raw) | iu | white
    u_folded = set(fold_parents(u_all))

    # 普通拦截：剔除保护名单、白名单、重要放行与重要拦截，折叠
    b = set(block_raw) - white - protected - iu - ib
    folded_b = set(fold_parents(b))

    # 重要拦截：仅被本地白名单或上游重要放行覆盖，普通 @@ 无法压过 $important
    ib_list = [d for d in fold_parents(ib) if not is_covered(d, white | iu)]
    ib_set = set(ib_list)

    # 收窄上游二级主域整域放行：用 $denyallow 排除明确列出的广告子域
    normal_u = u_folded - white
    denyallow_map = {}
    deny_subs = set()
    for d in sorted(normal_u):
        if d.count(".") != 1:
            continue
        subs = sorted(x for x in (folded_b | ib_set) if x.endswith("." + d))
        if not subs or len(subs) > DENYALLOW_MAX_ITEMS:
            continue
        if sum(len(s) for s in subs) > DENYALLOW_MAX_CHARS:
            continue
        denyallow_map[d] = subs
        deny_subs.update(subs)
    block_list = [d for d in sorted(folded_b)
                  if d in deny_subs or not is_covered(d, u_folded)]
    ib_list = [d for d in ib_list if d not in deny_subs]

    unblock_list = sorted(normal_u - set(denyallow_map))
    return block_list, unblock_list, ib_list, denyallow_map, sorted(white)


def write_rule_file(path, title, desc, block_list, unblock_list,
                    imp_block_list, denyallow_map, white_list):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tz = timezone(timedelta(hours=8))
    now = datetime.now(tz)
    version = now.strftime("%Y%m%d%H%M%S")
    timestr = now.strftime("%Y/%m/%d %H:%M:%S")
    total_block = len(block_list) + len(imp_block_list)
    total_unblock = len(unblock_list) + len(denyallow_map) + len(white_list)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("!\n")
        f.write("! Title: %s\n" % title)
        f.write("! Description: %s\n" % desc)
        f.write("! Homepage: %s\n" % HOMEPAGE)
        f.write("! Source: %s/dist/%s\n" % (RAW_BASE, os.path.basename(path)))
        f.write("! Version: %s\n" % version)
        f.write("! Last modified: %s\n" % timestr)
        f.write("! Blocked domains: %d\n" % total_block)
        f.write("! Unblocked domains: %d\n" % total_unblock)
        f.write("! Local whitelist: @@||domain^$important\n")
        f.write("!\n")
        for d in imp_block_list:
            f.write("||%s^$important\n" % d)
        for d in block_list:
            f.write("||%s^\n" % d)
        for d, subs in sorted(denyallow_map.items()):
            f.write("@@||%s^$denyallow=%s\n" % (d, "|".join(subs)))
        for d in unblock_list:
            f.write("@@||%s^\n" % d)
        for d in white_list:
            f.write("@@||%s^$important\n" % d)
    log("写出 %s：拦截 %d（重要 %d），放行 %d（收窄 %d，白名单 %d）" %
        (path, total_block, len(imp_block_list), total_unblock,
         len(denyallow_map), len(white_list)))


def write_clash_yaml(path, title, block_list, imp_block_list, white_list):
    """输出 Clash/Mihomo rule-set YAML（domain 类型），供 mihomo 转换为 .mrs。
    注：.mrs 不含 $important / $denyallow 语义；本地白名单与上游重要放行域名
    已从拦截负载中排除，因此单独使用任一档 rule-set 即可保留放行效果。
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tz = timezone(timedelta(hours=8))
    now = datetime.now(tz)
    timestr = now.strftime("%Y/%m/%d %H:%M:%S")
    payload = sorted((set(block_list) | set(imp_block_list)) - set(white_list))
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("#Title: %s\n" % title)
        f.write("#--------------------------------------\n")
        f.write("#Total lines: %d\n" % len(payload))
        f.write("#Update time: %s UTC+8\n" % timestr)
        f.write("#Homepage: %s\n" % HOMEPAGE)
        f.write("#License: https://github.com/milecho/adguard-filters/blob/main/LICENSE\n")
        f.write("\n")
        f.write("payload:\n")
        for d in payload:
            f.write("  - '%s'\n" % d)
    log("写出 %s：%d 条域名" % (path, len(payload)))


def prev_block_count(path):
    """读取上一版完整版的拦截条数，用于异常跌落的发布护栏。"""
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("! Blocked domains: "):
                try:
                    return int(line.split(":", 1)[1].strip())
                except ValueError:
                    return 0
    return 0


def prev_block_domains(path):
    if not os.path.exists(path):
        return set()
    s = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("||") and not line.startswith("@@"):
                s.add(line[2:].strip().rstrip("^").split("$")[0].strip())
    return s


def load_manifest():
    if not os.path.exists(MANIFEST_FILE):
        return {"sources": {}, "output_hash": "", "build_version": ""}
    try:
        with open(MANIFEST_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"sources": {}, "output_hash": "", "build_version": ""}


def write_manifest(manifest):
    os.makedirs(RULES_DIR, exist_ok=True)
    with open(MANIFEST_FILE, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")


def main():
    with open(SOURCES_FILE, encoding="utf-8") as f:
        cfg = json.load(f)
    tiers = cfg["tiers"]
    tier_sources = [(key, s) for key, t in tiers.items() for s in t["sources"]]
    category_sources = cfg.get("category_sources", {}).get("ads_only", {}).get("sources", [])
    all_sources = [(key, s) for key, s in tier_sources] + [("ads_only", s) for s in category_sources]

    tier_block = {key: set() for key in tiers}
    tier_unblock = {key: set() for key in tiers}
    tier_imp_block = {key: set() for key in tiers}
    tier_imp_unblock = {key: set() for key in tiers}
    tier_names = {key: [] for key in tiers}
    ads_block, ads_unblock, ads_imp_block, ads_imp_unblock = set(), set(), set(), set()
    ads_names = []
    failed = []
    source_hashes = {}

    def work(key, src):
        last_err = None
        for _ in range(2):
            try:
                text = fetch(src["url"], timeout=60)
                return key, src, text, None
            except Exception as e:
                last_err = e
                time.sleep(1)
        return key, src, None, last_err

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(work, key, s) for key, s in all_sources]
        for fut in as_completed(futures):
            key, src, text, err = fut.result()
            if err:
                failed.append((key, src["name"]))
                log("[FAIL] [%s] %s: %s" % (key, src["name"], err), file=sys.stderr)
                continue
            b, u, ib, iu = extract_domains(text, src["type"])
            source_hashes[src["name"]] = {
                "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
                "lines": len(text.splitlines()),
            }
            if key == "ads_only":
                ads_block |= b
                ads_unblock |= u
                ads_imp_block |= ib
                ads_imp_unblock |= iu
                ads_names.append(src["name"])
            else:
                tier_block[key] |= b
                tier_unblock[key] |= u
                tier_imp_block[key] |= ib
                tier_imp_unblock[key] |= iu
                tier_names[key].append(src["name"])
            log("[OK] [%s] %-32s block=%d unblock=%d important=%d/%d" %
                (key, src["name"], len(b), len(u), len(ib), len(iu)))

    if failed:
        log("警告：%d 个源下载失败：%s" % (len(failed), ", ".join(n for _, n in failed)))
    if len(failed) > len(all_sources) * 0.3:
        log("错误：失败源超过 30%%，终止以免发布残缺规则。", file=sys.stderr)
        sys.exit(1)
    for key in tiers:
        if not tier_names[key]:
            log("错误：分组 %s 无可用源，终止。" % key, file=sys.stderr)
            sys.exit(1)
    if category_sources and not ads_names:
        log("错误：纯广告分组无可用源，终止。", file=sys.stderr)
        sys.exit(1)

    white = load_whitelist()
    china = load_china()
    protected = load_infra()

    all_block = set().union(*tier_block.values())
    all_unblock = set().union(*tier_unblock.values())
    all_imp_block = set().union(*tier_imp_block.values())
    all_imp_unblock = set().union(*tier_imp_unblock.values())
    block_full, unblock_full, imp_full, deny_full, white_full = build_sets(
        all_block, all_unblock, white, protected, all_imp_block, all_imp_unblock
    )

    prev_path = os.path.join(OUT_DIR, "adguard.txt")
    prev = prev_block_count(prev_path)
    prev_domains = prev_block_domains(prev_path)
    if prev and (len(block_full) + len(imp_full)) < prev * 0.9:
        log("错误：本次拦截 %d 条，低于上一版 %d 条的 90%%，终止发布。" %
            (len(block_full) + len(imp_full), prev), file=sys.stderr)
        sys.exit(1)

    # Lite 版：完整版中仅保留国内域名
    china_unblock = set(unblock_full) | set(deny_full)
    block_lite = [d for d in block_full if is_china_domain(d, china)]
    imp_lite = [d for d in imp_full if is_china_domain(d, china)]
    unblock_lite = [d for d in unblock_full if is_china_domain(d, china)]
    white_lite = [d for d in white_full if is_china_domain(d, china)]
    deny_lite = {d: subs for d, subs in deny_full.items() if is_china_domain(d, china)}

    # 通用基线：仅 baseline 分组
    block_base, unblock_base, imp_base, deny_base, white_base = build_sets(
        tier_block["baseline"], tier_unblock["baseline"], white, protected,
        tier_imp_block["baseline"], tier_imp_unblock["baseline"]
    )

    # 激进补充：optional 中剔除基线已覆盖、保护名单与白名单，输出纯补充拦截
    opt_only = tier_block["optional"] - tier_block["baseline"] - tier_unblock["baseline"]
    imp_opt = tier_imp_block["optional"] - tier_imp_block["baseline"] - tier_imp_unblock["baseline"]
    block_aggr, _, imp_aggr, _, _ = build_sets(
        opt_only, set(), white, protected, imp_opt, set()
    )

    # 纯广告（按性质分档）：仅广告类源，不含隐私/遥测/不受欢迎规则
    block_ads, unblock_ads, imp_ads, deny_ads, white_ads = build_sets(
        ads_block, ads_unblock, white, protected, ads_imp_block, ads_imp_unblock
    )

    all_names = "、".join(s["name"] for _, s in tier_sources)
    base_names = "、".join(tier_names["baseline"])
    aggr_names = "、".join(tier_names["optional"])
    ads_names_str = "、".join(ads_names)

    outputs = [
        ("adguard.txt", "AdGuard Filters",
         "适用于 AdGuard / AdGuard Home / AdGuard DNS 的完整版合并规则，含公共基础设施保护、核心业务白名单与 $important 优先级放行。规则源：%s。" % all_names,
         block_full, unblock_full, imp_full, deny_full, white_full),
        ("adguard-lite.txt", "AdGuard Filters Lite",
         "仅含国内域名的轻量规则，含公共基础设施保护、核心业务白名单与 $important 优先级放行。规则源：%s。" % all_names,
         block_lite, unblock_lite, imp_lite, deny_lite, white_lite),
        ("adguard-baseline.txt", "AdGuard Filters Baseline",
         "通用基线（默认启用，低误报），含公共基础设施保护、核心业务白名单与 $important 优先级放行。规则源：%s。" % base_names,
         block_base, unblock_base, imp_base, deny_base, white_base),
        ("adguard-aggressive.txt", "AdGuard Filters Aggressive",
         "激进补充（按需与通用基线同时订阅），仅含基线未覆盖的补充拦截。规则源：%s。" % aggr_names,
         block_aggr, [], imp_aggr, {}, []),
        ("adguard-ads-only.txt", "AdGuard Filters Ads Only",
         "仅广告规则（不含隐私/遥测/不受欢迎类别），含保护名单与 $important 白名单。规则源：%s。" % ads_names_str,
         block_ads, unblock_ads, imp_ads, deny_ads, white_ads),
    ]

    for fname, title, desc, b, u, ib, dm, wl in outputs:
        write_rule_file(os.path.join(OUT_DIR, fname), title, desc, b, u, ib, dm, wl)
        yaml_name = fname[:-4] + ".yaml"
        write_clash_yaml(os.path.join(OUT_DIR, yaml_name), title, b, ib, wl)

    # 源哈希、停更巡检与构建判重
    today = datetime.now(timezone(timedelta(hours=8))).date()
    old_manifest = load_manifest()
    old_sources = old_manifest.get("sources", {})
    stale = []
    manifest_sources = {}
    for name, info in sorted(source_hashes.items()):
        prev_info = old_sources.get(name, {})
        changed = prev_info.get("sha256") != info["sha256"]
        last_changed = today.isoformat() if changed else prev_info.get("last_changed", today.isoformat())
        if not changed:
            try:
                days = (today - datetime.strptime(last_changed, "%Y-%m-%d").date()).days
                if days >= 7:
                    stale.append((name, days))
            except ValueError:
                pass
        manifest_sources[name] = {
            "sha256": info["sha256"], "lines": info["lines"], "last_changed": last_changed
        }

    output_hash = hashlib.sha256()
    for fname, *_ in outputs:
        with open(os.path.join(OUT_DIR, fname), "rb") as f:
            output_hash.update(hashlib.sha256(f.read()).digest())
    out_hash = output_hash.hexdigest()
    version = datetime.now(timezone(timedelta(hours=8))).strftime("%Y%m%d%H%M%S")
    write_manifest({"sources": manifest_sources, "output_hash": out_hash, "build_version": version})

    skip = out_hash == old_manifest.get("output_hash")
    if os.environ.get("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as f:
            f.write("SKIP_PUBLISH=%s\n" % ("1" if skip else "0"))
            f.write("BUILD_VERSION=%s\n" % version)
    log("内容判重：%s（%s）" % ("无变化，可跳过提交" if skip else "有变化", out_hash[:12]))

    # 变更摘要（与写入前读取的上一版对比）
    cur_domains = set(block_full) | set(imp_full)
    added = cur_domains - prev_domains
    removed = prev_domains - cur_domains
    new_apex = [d for d in added if d.count(".") == 1]
    new_apex.sort(key=lambda d: (d.count("."), d))
    summary = [
        "## AdGuard Filters 构建摘要（%s）" % version, "",
        "| 产物 | 拦截 | 放行 | 重要拦截 | 放行收窄 |",
        "|---|---:|---:|---:|---:|",
    ]
    for fname, title, desc, b, u, ib, dm, wl in outputs:
        summary.append("| %s | %d | %d | %d | %d |" %
                       (fname, len(b) + len(ib), len(u) + len(dm) + len(wl), len(ib), len(dm)))
    summary += [
        "",
        "- 失败源：%d%s" % (len(failed), "（%s）" % ", ".join(n for _, n in failed) if failed else ""),
        "- 停更告警（≥7 天未变）：%d%s" % (len(stale), "（%s）" % ", ".join("%s %d天" % x for x in stale) if stale else ""),
        "- 与上一版完整版对比：新增 %d / 移除 %d 条拦截" % (len(added), len(removed)),
        "- 新增拦截主域 Top 20：%s" % (", ".join(new_apex[:20]) if new_apex else "无"),
        "- 国内域名清单：%d；保护主域：%d；本地白名单：%d" % (len(china), len(protected), len(white)),
    ]
    summary_text = "\n".join(summary) + "\n"
    log("\n" + summary_text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary_text)

    log("\n完成：完整版 %d / Lite %d / 基线 %d / 激进补充 %d / 纯广告 %d；国内域名清单 %d；保护名单 %d；白名单 %d。" %
        (len(block_full) + len(imp_full), len(block_lite) + len(imp_lite),
         len(block_base) + len(imp_base), len(block_aggr) + len(imp_aggr),
         len(block_ads) + len(imp_ads), len(china), len(protected), len(white)))


if __name__ == "__main__":
    main()
