# AdGuard Filters

去广告合并规则，定时自动更新。适用于 **AdGuard / AdGuard Home / AdGuard DNS**。

个人收藏了不少广告过滤规则，每次往新设备添加都要逐个配置，于是写了这个项目：定时拉取各上游规则源，合并去重、剔除无效项，生成一份可直接订阅的 AdGuard 规则。

## 说明

1. 定时从上游规则源获取更新，合并、去重、父子域名折叠。
2. 规则源中包含大量已失效域名与误杀项，本项目统一过滤；误杀可通过白名单（`rules/white.txt`）放行。
3. 本项目仅对上游规则做合并、去重、清洗，不新增拦截规则。发现误拦截请向上游规则反馈，也可在本仓库 `rules/white.txt` 临时放行。
4. 提供两个版本：**完整版**（国内外域名全量）与 **Lite 版**（仅国内域名，体积更小）。
5. 每 8 小时自动更新一次，产物提交到 `dist/` 目录。

## 订阅链接

| 规则 | 说明 | 原始链接 | 加速链接 |
|:-|:-|:-|:-|
| 完整版 | AdGuard / AdGuard Home / AdGuard DNS，全量域名 | [原始链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.txt) | [gh-proxy](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.txt) |
| Lite 版 | 仅国内域名，体积更小 | [原始链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.txt) | [gh-proxy](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.txt) |

在 AdGuard 中的添加方式：**设置 → 广告拦截 → 自定义过滤规则 → 添加订阅**，粘贴上方链接即可。

## 上游规则源

感谢各位广告过滤规则维护者的辛苦付出。本项目引用以下仍活跃维护的源：

| 规则 | 类型 | 原始链接 |
|:-|:-|:-|
| AdGuard Base filter | filter | [链接](https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt) |
| AdGuard Chinese filter | filter | [链接](https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_224_Chinese/filter.txt) |
| AdGuard Mobile Ads filter | filter | [链接](https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt) |
| AdGuard DNS filter | dns | [链接](https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt) |
| AdRules DNS List | dns | [链接](https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt) |
| CJX's Annoyance List | filter | [链接](https://raw.githubusercontent.com/cjx82630/cjxlist/master/cjx-annoyance.txt) |
| EasyList | filter | [链接](https://easylist-downloads.adblockplus.org/easylist.txt) |
| EasyList China | filter | [链接](https://easylist-downloads.adblockplus.org/easylistchina.txt) |
| EasyPrivacy | filter | [链接](https://easylist-downloads.adblockplus.org/easyprivacy.txt) |
| jiekouAD | filter | [链接](https://raw.githubusercontent.com/damengzhu/banad/main/jiekouAD.txt) |
| AWAvenue Ads Rule | dns | [链接](https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt) |
| DNS-Blocklists PRO mini | dns | [链接](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.mini.txt) |
| OISD Basic | dns | [链接](https://abp.oisd.nl/basic/) |
| StevenBlack hosts | host | [链接](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts) |
| Pollock hosts | host | [链接](https://someonewhocares.org/hosts/hosts) |
| blackmatrix7 AdvertisingLite | filter | [链接](https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/AdGuard/AdvertisingLite/AdvertisingLite.txt) |
| anti-AD for AdGuard | filter | [链接](https://anti-ad.net/adguard.txt) |
| OISD Big (domainswild) | dns | [链接](https://big.oisd.nl/domainswild) |

完整机器可读清单见 [`sources.json`](sources.json)。

## 目录结构

```
.
├── generate.py          # 生成脚本（纯 Python 标准库）
├── sources.json         # 上游规则源清单
├── rules/
│   ├── white.txt        # 白名单（误杀放行）
│   └── china.txt        # 国内域名清单（用于 Lite 版判定）
├── dist/
│   ├── adguard.txt      # 完整版规则
│   └── adguard-lite.txt # Lite 版规则
└── .github/workflows/
    └── update.yml       # 定时更新工作流
```

## 本地生成

```bash
python generate.py
```

无需安装第三方依赖。

## 参考与致谢

- 布局与合并逻辑参考 [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters)
- 订阅方案参考 [TG-Twilight/AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)
- 补充规则源来自 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)
- 白名单与国内域名清单参考 217heidai/adblockfilters 的公开数据
