# AdGuard Filters

去广告合并规则，定时自动更新。适用于 **AdGuard / AdGuard Home / AdGuard DNS**。

个人收藏了不少广告过滤规则，每次往新设备添加都要逐个配置，于是写了这个项目：定时拉取各上游规则源，合并去重、剔除无效项，生成一份可直接订阅的 AdGuard 规则。

## 说明

1. 定时从上游规则源获取更新，合并、去重、父子域名折叠。
2. 规则源中包含大量已失效域名与误杀项，本项目统一过滤；误杀可通过白名单（`rules/white.txt`）放行。
3. 本项目仅对上游规则做合并、去重、清洗，不新增拦截规则。发现误拦截请向上游规则反馈，也可在本仓库 `rules/white.txt` 临时放行。
4. 提供两个版本：**完整版**（国内外域名全量）与 **Lite 版**（仅国内域名，体积更小）。
5. 每 24 小时自动更新一次（北京时间每天 08:00），产物提交到 `dist/` 目录。

## 订阅链接

| 规则 | 说明 | 原始链接 | 加速链接 |
|:-|:-|:-|:-|
| 完整版 | AdGuard / AdGuard Home / AdGuard DNS，全量域名 | [原始链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.txt) | [gh-proxy](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.txt) |
| Lite 版 | 仅国内域名，体积更小 | [原始链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.txt) | [gh-proxy](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.txt) |

在 AdGuard 中的添加方式：**设置 → 广告拦截 → 自定义过滤规则 → 添加订阅**，粘贴上方链接即可。

## Clash / Mihomo 规则集

提供 Clash rule-set 格式（`.yaml` 源码与 `.mrs` 二进制），适用于 **Mihomo / Clash.Meta**。

| 规则 | 说明 | 原始链接 |
|:-|:-|:-|
| 完整版 .mrs | 全量域名，二进制规则集 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.mrs) |
| Lite 版 .mrs | 仅国内域名，二进制规则集 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.mrs) |
| 完整版 .yaml | 全量域名，rule-set 源码 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-clash.yaml) |
| Lite 版 .yaml | 仅国内域名，rule-set 源码 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite-clash.yaml) |

在 Mihomo 配置中通过 `rule_providers` 引用，类型选 `http`、格式选 `mrs`，填入上方 `.mrs` 链接即可。

## 上游规则源

1. 感谢各位广告过滤规则维护者大佬的辛苦付出。
2. 项目中资源来自互联网上其他开源项目（具体以不同目录的说明为准），这里主要进行一些整合和备份。对于此类资源，无法对使用过程中出现的任何问题进行解答，您需要联系原作者。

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


## 外部资源

项目中资源来自互联网上其他开源项目（具体以各上游源的说明为准），这里主要进行一些整合和备份。对于此类资源，无法对使用过程中出现的任何问题进行解答，您需要联系原作者。

地址：各上游源原始链接见上文「上游规则源」表格，机器可读清单见 [`sources.json`](sources.json)。

## 感谢

以下排名不分先后

[@217heidai](https://github.com/217heidai) [@TG-Twilight](https://github.com/TG-Twilight) [@blackmatrix7](https://github.com/blackmatrix7) [@AdguardTeam](https://github.com/AdguardTeam) [@Cats-Team](https://github.com/Cats-Team) [@cjx82630](https://github.com/cjx82630) [@damengzhu](https://github.com/damengzhu) [@hagezi](https://github.com/hagezi) [@sjhgvr](https://github.com/sjhgvr) [@StevenBlack](https://github.com/StevenBlack)
