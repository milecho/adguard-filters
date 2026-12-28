# AdGuard Filters

分层去广告合并规则，定时自动更新。适用于 **AdGuard / AdGuard Home / AdGuard DNS**。

个人收藏了不少广告过滤规则，每次往新设备添加都要逐个配置，于是写了这个项目：按分组拉取各上游规则源，合并去重、剔除无效项，生成可直接订阅的分档规则。

## 说明

1. 定时从上游规则源获取更新，合并、去重、父子域名折叠，并自动更新国内域名清单（`rules/china.txt`，本地补充见 `rules/china-custom.txt`）。
2. 按类别分层：**通用基线**（默认启用，低误报）、**激进补充**（按需与基线叠加）、**Lite 版**（仅国内域名）、**纯广告**（仅广告、不含隐私与不受欢迎类别）、**完整版**（全量）。公共基础设施与常用大厂主域禁止整域拦截，仅允许精确子域拦截，避免误伤企业邮箱、云存储与小程序。
3. 规则语义处理：跳过 `$third-party` 等 AdGuard Home DNS 层不支持的限定选项；应用上游 `$badfilter` 撤销语义；本地白名单以 `@@||domain^$important` 输出，防止被其他订阅的 `$important` 规则压过；宽泛的二级主域整域放行以 `$denyallow` 收窄，避免连带放行追踪域名。
4. 分类说明：成人内容与恶意/钓鱼建议使用 AdGuard Home 内置的「使用 AdGuard【家长控制】服务」「使用 AdGuard【浏览安全】网页服务」「强制安全搜索」，不混入广告合并表；浏览器元素隐藏与第一方广告规则请交给浏览器扩展处理。
5. 每 24 小时自动更新一次，产物提交到 `dist/` 目录；内容无变化时跳过提交，并同步发布压缩资产到 Releases。源哈希与停更巡检、变更摘要见每次构建日志；`scripts/check_dead_domains.py` 每周对失效域名做国内外多 DNS 交叉抽检，仅出报告、不自动删除规则。

## 订阅链接

| 规则 | 说明 | 原始链接 | 加速链接 | yaml | mrs |
|:-|:-|:-|:-|:-|:-|
| 通用基线 | 默认启用，低误报，含公共基础设施保护与核心业务白名单 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-baseline.txt) | [链接](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-baseline.txt) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-baseline.yaml) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-baseline.mrs) |
| 激进补充 | 按需与通用基线同时订阅，更强拦截，误报需自行处理 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-aggressive.txt) | [链接](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-aggressive.txt) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-aggressive.yaml) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-aggressive.mrs) |
| Lite 版 | 仅国内域名，体积更小，含保护名单与白名单 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.txt) | [链接](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.txt) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.yaml) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-lite.mrs) |
| 纯广告 | 仅广告类别，不含隐私/遥测与更新推送等不受欢迎类别 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-ads-only.txt) | [链接](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-ads-only.txt) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-ads-only.yaml) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard-ads-only.mrs) |
| 完整版 | 国内外域名全量，含保护名单与白名单 | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.txt) | [链接](https://gh-proxy.com/https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.txt) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.yaml) | [链接](https://raw.githubusercontent.com/milecho/adguard-filters/main/dist/adguard.mrs) |

在 AdGuard Home 中的添加方式：**过滤器 → DNS 拦截列表 → 添加订阅**，粘贴上方链接即可。建议只启用「通用基线」；需要更强拦截时再叠加「激进补充」。不同设备需要差异化放行或拦截时，在「设置 → 客户端设置」为设备打标签，再用自定义规则 `$client` / `$ctag` 实现（`.mrs` 格式不支持此类规则）。

**`.mrs` 使用边界**：Mihomo rule-set 的 `domain` 类型仅表达域名拦截，不含 `$important` / `$denyallow` 语义；本仓库 `.mrs` 已从拦截负载中排除本地白名单与上游重要放行域名，单独加载任一档即可保留放行效果，无法压过 Mihomo 中其他规则集的拦截。需要完整放行优先级与 `$denyallow` 收窄时请使用 txt 订阅。

## 上游规则源

1. 感谢各位广告过滤规则维护者大佬的辛苦付出。
2. AdGuard Base / Mobile Ads、EasyList、EasyPrivacy 已由 AdGuard DNS filter 合成，不再单独订阅；CJX's Annoyance List 属浏览器补充表，不在 DNS 层使用；anti-AD 按上游提示改用 `easylist.txt`。
3. `blackmatrix7/ios_rule_script` 的 README 含禁止转载与仅限学习研究的特别声明，引用其规则时请以原项目说明为准（合规提示）。

| 规则 | 分组 | 类型 | 原始链接 |
|:-|:-|:-|:-|
| AdGuard DNS filter | 通用基线 | dns | [链接](https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt) |
| OISD Basic | 通用基线 | dns | [链接](https://abp.oisd.nl/basic/) |
| AWAvenue Ads Rule | 通用基线 | dns | [链接](https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt) |
| anti-AD for AdGuard Home | 通用基线 | filter | [链接](https://anti-ad.net/easylist.txt) |
| AdGuard Chinese filter | 国内侧补充 | filter | [链接](https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_224_Chinese/filter.txt) |
| EasyList China | 国内侧补充 | filter | [链接](https://easylist-downloads.adblockplus.org/easylistchina.txt) |
| jiekouAD | 国内侧补充 | filter | [链接](https://raw.githubusercontent.com/damengzhu/banad/main/jiekouAD.txt) |
| AdRules DNS List | 国内侧补充 | dns | [链接](https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt) |
| blackmatrix7 AdvertisingLite | 国内侧补充 | filter | [链接](https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/AdGuard/AdvertisingLite/AdvertisingLite.txt) |
| OISD Big (domainswild) | 激进补充 | dns | [链接](https://big.oisd.nl/domainswild) |
| DNS-Blocklists PRO mini | 激进补充 | dns | [链接](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.mini.txt) |
| StevenBlack hosts | 激进补充 | host | [链接](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts) |
| Pollock hosts | 激进补充 | host | [链接](https://someonewhocares.org/hosts/hosts) |
| AWAvenue Ads Only | 纯广告 | dns | [链接](https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Adguard-Only.Ads.txt) |
| anti-AD for AdGuard Home | 纯广告 | filter | [链接](https://anti-ad.net/easylist.txt) |


## 外部资源

项目中资源来自互联网上其他开源项目（具体以各上游源的说明为准），这里主要进行一些整合和备份。对于此类资源，无法对使用过程中出现的任何问题进行解答，您需要联系原作者。

地址：各上游源原始链接见上文「上游规则源」表格，机器可读清单见 [`sources.json`](sources.json)。

## 感谢

以下排名不分先后

[@217heidai](https://github.com/217heidai) [@TG-Twilight](https://github.com/TG-Twilight) [@blackmatrix7](https://github.com/blackmatrix7) [@AdguardTeam](https://github.com/AdguardTeam) [@Cats-Team](https://github.com/Cats-Team) [@cjx82630](https://github.com/cjx82630) [@damengzhu](https://github.com/damengzhu) [@hagezi](https://github.com/hagezi) [@sjhgvr](https://github.com/sjhgvr) [@StevenBlack](https://github.com/StevenBlack)
