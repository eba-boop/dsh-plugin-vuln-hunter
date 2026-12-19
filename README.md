# dsh-plugin-vuln-hunter

DeepSeek Harness 插件：让模型查询 OSV 公开漏洞库，并结合 EPSS 与 CISA KEV 排出风险优先级；支持单个查询、依赖清单与 lockfile（npm / pnpm / yarn / Cargo / Go，含传递依赖）批量扫描、生成 Markdown 报告、在用户确认后安全地升级修复，以及在书面授权范围内做非侵入式授权资产盘点（历史快照对比、18 类服务指纹 OSV 核对 + 多信源归属与原因分类、配置与暴露面风险识别（TLS 协议/弱套件、证书到期、安全响应头、Redis/MongoDB/Docker API 等暴露）、TLS 1.0/1.1 锁定版本三态探测、本机监听面归属（端口→进程/服务/文件版本）与漏扫覆盖对比、endoflife.date 生命周期（EOL）核对（30+ 产品 + Windows/Ubuntu/Debian 操作系统）、可选 deepProbe 只读协议版本查询、Markdown 报告 / HTML 巡检卡片、资产清单导出、命令行定时巡检）。零 npm 依赖，Node.js 18+。

仓库地址：<https://github.com/eba-boop/dsh-plugin-vuln-hunter>

## 安装（新电脑从 GitHub 下载即用）

零 npm 依赖，只需要 Node.js 18+（DeepSeek Harness 自带 Node 24 即可），不需要 `npm install`。

1. 下载代码（二选一）：
   - `git clone https://github.com/eba-boop/dsh-plugin-vuln-hunter.git`
   - 或在仓库页面 **Code → Download ZIP** 后解压到任意目录（目录路径建议不含空格和中文）
2. 打开 DeepSeek Harness → 侧栏「插件」→「添加插件」→ 填入插件目录的**绝对路径**（含 `package.json` 和 `index.js` 的那一层）→ 保存并启用。
3. 可选自检（应输出 34 项全部通过，需要联网访问 OSV / EPSS / KEV / endoflife.date）：
   ```bash
   node scripts/selftest.mjs
   ```
4. 在对话里让模型调用 `vuln_lookup` / `vuln_scan_manifest` / `asset_scan` 等工具即可；不想装 dsh 也可以在终端直接用[独立 CLI](#命令行cli与-ci-门禁)。

### 更新到新版本

- `git clone` 方式：进入插件目录执行 `git pull`，然后在 dsh「插件」页把本插件**停用再启用**（或重启 dsh）。
- 覆盖 ZIP 方式：把新版本文件覆盖到原目录（不要删 `node_modules` 之类项目文件，本插件本身不产生运行数据；授权清单和历史快照 `.vuln-hunter-history/` 请自行保留），再停用启用。
- 查看当前版本：`package.json` 的 `version` 字段、`node bin/vuln-hunter.mjs --version`，或仓库的 Releases / Tags 页面与 `CHANGELOG.md`。
- 更新前可先跑 `node scripts/selftest.mjs` 确认本机环境与新版本兼容。

## 提供的工具

- `vuln_lookup(ecosystem, package, version)`：查询某个开源组件指定版本的公开已知漏洞（CVE/GHSA、严重度、修复版本、EPSS、是否在 KEV）。
- `vuln_scan_manifest(path)`：读取本地依赖清单或 lockfile，批量查询其中每个依赖的已知漏洞，按风险优先级排序汇总。返回字段含 `text / manifest / kind / meta / scanned / skipped / failed / vulnerable`。支持：
  - `package.json`（dependencies / devDependencies / optionalDependencies）
  - `package-lock.json` / `npm-shrinkwrap.json`（v2/v3 与 v1 格式）：按实际安装版本解析，覆盖**直接依赖与传递依赖**，并统计直接/传递数量（v1 格式因缺少根依赖清单只给总数，不伪造直接依赖数）
  - `pnpm-lock.yaml` / `pnpm-lock.yml`（lockfileVersion 6.x 与 9.x）：只解析 `packages:` + `importers:`（`snapshots:` 键与 packages 重复，跳过以免重复计数）；自动剥离 `(peer@x)` 后缀并去重；`importers` 三个依赖组都记为直接依赖；`link:` / `file:` / `workspace:` 本地包不查询，tarball / git URL 版本落 `skipped` 并标注「非 registry 版本」
  - `yarn.lock`（Yarn Classic v1 与 Yarn Berry v2+）：解析 `version "x.y.z"` / `version: x.y.z` 与多行描述符；`workspace:` / `link:` / `file:` 本地包单列；git / tarball 等非 registry 来源落 `skipped`；**两种格式都没有根依赖清单，`meta.direct = null`，摘要显示「含传递依赖」，不伪造直接依赖数量**
  - `Cargo.lock`（`[[package]]` 块）：按 `crates.io` 生态查询，同名多版本都保留；`registry+` / `sparse+` 来源才查询，`git+` 等非 registry 来源落 `skipped`，无 `source` 的本地路径 / 工作区包记入 `localDeps`；`meta.direct = null`
  - `go.mod`（只解析 `require` 块与单行 `require`，忽略 `replace` / `exclude` / `retract`）：版本保留 `v` 前缀原样按 `Go` 生态查询；`// indirect` 标记传递依赖，直接/传递数量据此统计
  - `requirements*.txt`（仅解析 `name==version` 形式）
  - 多个依赖时使用 OSV 批量接口（每批 100 个）查询，再按漏洞编号拉取详情；批量失败会自动降级为逐个查询。lockfile 单次最多扫描 1500 个依赖，普通清单 80 个；超出上限时**优先保留直接依赖**，其余按包名排序截断并在 `skipped` 说明
  - 去重 key 对 `Go` / `crates.io` / `Maven` 保留大小写，npm / PyPI 不区分大小写
  - **锁文件命中项的只读增强**：`vulnerable` 中来自 lockfile 的条目额外带 `parents`（从 lockfile 反查「谁把它带进来的」，如 pnpm `snapshots`、npm `packages[*].dependencies` / v1 嵌套树、yarn 依赖块；拿不到就返回空数组，不猜）、`commands`（对应包管理器的只读升级/排查命令，如 `pnpm update zod@4.6.6` + `pnpm why zod`、`npm audit fix`、`yarn up`、`cargo update -p`、`go get`）与 `overrideTemplate`（`overrides` / `pnpm.overrides` / `resolutions` JSON 片段，仅作字符串参考，**绝不写入文件**）
  - 仍不支持：`pom.xml`、`go.sum`、`composer.lock`、`Gemfile.lock`（原因见文末「边界」）
- `vuln_report(path, output?)`：扫描依赖清单或 lockfile 并生成 Markdown 漏洞报告（修复顺序总览表、逐条漏洞明细、未命中依赖、跳过项、说明与边界；lockfile 命中项附带引入方、建议命令与依赖覆盖片段；`package.json` 扫描额外列出范围声明与本地包，并提示同目录可改扫的 lockfile）。默认写到清单所在目录 `vuln-report-YYYYMMDD-HHmmss.md`，也可用 `output` 指定 `.md` 路径。
- `vuln_fix(path, apply?, install?)`：为可修复的依赖计算“能清掉全部漏洞的最低目标版本”（会先在候选版本上复查 OSV，必要时继续抬升），并生成修复方案。
  - 默认 `apply=false`（**dry-run**）：只返回计划、每个依赖的等效命令、是否跨大版本，不修改任何文件。
  - `apply=true`（需用户明确确认）：先把清单备份为 `<清单>.bak-<时间戳>`，再改写 `package.json` 或 `requirements*.txt` 的版本声明；随后自动复扫并对比漏洞数。
  - `install=true`（仅 npm 且需 `apply=true`）：在清单目录执行 `npm install --no-audit --no-fund`，自动生成/更新 lockfile。
  - 不支持直接修改任何 lockfile（`package-lock.json` / `npm-shrinkwrap.json` / `pnpm-lock.yaml` / `yarn.lock` / `Cargo.lock` / `go.mod` 一律拒绝并给出对应包管理器命令，不会改写或触碰文件）；`install=true` 单独使用会被拒绝。
- `asset_scan(path, confirm?, output?, history?, webhook?, webhookType?, webhookSecret?, webhookAlways?, includePaths?, legacyTlsProbe?, deepProbe?)`：**授权资产扫描**（非侵入式盘点）。读取授权范围清单 JSON，只扫描清单里登记的目标与端口，做 TCP 连通性、TLS 证书与协商协议/套件、HTTP HEAD 响应头与服务横幅识别，自动给出**配置与暴露面风险**（含 `critical` 紧急级别）、**服务指纹 OSV 漏洞核对**与 **endoflife.date 生命周期（EOL）核对**，可选输出 Markdown 报告或**单文件 HTML 巡检卡片**（`output` 以 `.md` 结尾写 Markdown，以 `.html` 结尾写可离线打开的卡片，支持深色模式与打印，无任何外部资源；卡片与报告内嵌最近巡检趋势并展示范围缺口），可选把结果推送到 Webhook：
  - 省略 `confirm`：**dry-run 预检**，校验授权与范围并返回计划，不发起任何网络请求。
  - `confirm` 必须与清单中的 `authorizationRef` 完全一致才会真正发包；不一致直接拒绝，且不发包。
  - 清单必填 `scope`、`authorizedBy`、`authorizationRef`、`validFrom`、`validUntil`、`assets`；公网目标支持两种显式放行方式：资产级 `"allowPublic": true`（最小授权，推荐）或清单级 `"allowPublicTargets": true`（默认 `false`）。
  - **范围缺口（公网目标未授权）不再静默丢弃，也不再拖垮整份清单**：未获授权放行的公网 IP（或域名解析到的公网地址）不会被扫描，而是列入 `scopeGaps`（字段 `name/target/address/reason/level/title/detail`，`reason=public-not-authorized`），同时作为 `category=scope` 的高风险项写入 `risks`，在正文、Markdown、HTML 卡片、趋势看板、Webhook 原因与 `asset_inventory` 台账中显式告警；其余已授权目标照常扫描。确认授权后给对应资产加 `"allowPublic": true` 并复扫即可关闭缺口。若本次没有任何可扫描目标，则不写入空快照污染历史。
  - 支持单个 IP、IPv4 CIDR（单次最多展开 64 个地址，自动剔除网络号/广播地址）、域名（执行时解析，最多取 4 个地址，HTTPS 带 SNI）。
  - 硬上限：64 个目标、每目标最多 24 个端口、总计最多 1200 次连接；并发 8；TCP 连接超时 1.5s；HTTP/TLS 读超时 1.2s。
  - 直接拒绝：云元数据/链路本地地址（`169.254.0.0/16`、`fe80::`）、组播与保留地址、`0.0.0.0`、超出上限的网段；域名解析到越界地址时在发包前中止；授权过期或未生效直接拒绝。域名解析到未授权的公网地址时不会中止整次扫描，而是跳过该地址并列入范围缺口。
  - 只做连通性与指纹识别：不做漏洞验证或利用、不发送攻击载荷、不尝试登录或绕过认证、不做目录爆破或压力测试。
  - 端口探测顺序：TCP 连接 → 443/8443/9443 先做 TLS 握手并读证书、协商协议版本与加密套件 → 发一次 `HEAD /` 取状态码、`Server`/`X-Powered-By` 等响应头并检查安全响应头 → 非 HTTP 服务记录首行横幅（如 SSH banner、VNC `RFB 003.008`）。
  - **巡检历史与对比**（`history` 默认 `true`）：每次实际扫描后把结果与摘要（`summary`：开放端口数、各风险等级数量、EOL 问题数、范围缺口数、新增/关闭/变化数、公网目标数）写入授权清单同目录的 `.vuln-hunter-history/<清单名>-<哈希>.json`（最多保留最近 30 次），并与上一次快照对比：新增开放端口 `diff.added`、已关闭端口 `diff.removed`、指纹或状态变化 `diff.changed`（协议、HTTP 状态、Server、证书主题/签发者/到期、横幅）。首次扫描 `diff.baseline=true`；`history=false` 时不读写快照也不对比。历史文件读写失败不影响扫描本身，只在 `warnings` 中提示。结果项新增 `isPublic` 标记目标是否公网地址。
  - **服务指纹 OSV 核对**：把识别到的产品与版本映射到 OSV 生态包后查询已知漏洞，并复用 EPSS/KEV 富化。当前映射表覆盖 16 类产品：`Jetty(x.y.z)` → Maven `org.eclipse.jetty:jetty-server`、`Undertow/x.y.z` → Maven `io.undertow:undertow-core`、`gunicorn/x.y.z` → PyPI `gunicorn`、`Werkzeug/x.y.z` → PyPI `werkzeug`、`TwistedWeb/x.y.z` → PyPI `Twisted`、`CherryPy/x.y.z` → PyPI `CherryPy`、`waitress/x.y.z` → PyPI `waitress`、`TornadoServer/x.y.z` → PyPI `tornado`、`aiohttp/x.y.z` → PyPI `aiohttp`、`uvicorn/x.y.z` → PyPI `uvicorn`、`daphne/x.y.z` → PyPI `daphne`、`mod_wsgi/x.y.z` → PyPI `mod_wsgi`、`meinheld/x.y.z` → PyPI `meinheld`、`WEBrick/x.y.z` → RubyGems `webrick`、`Phusion Passenger(R) x.y.z` → RubyGems `passenger`、`Cowboy/x.y.z` → Hex `cowboy`。其他常见产品（nginx、Apache、IIS、PHP、OpenSSH、OpenResty）以及响应头不含版本的产品（Apache-Coyote/Tomcat、Kestrel、Express、Caddy、Hypercorn、无版本的 uvicorn/Puma）在 `fingerprintUnmapped` 中明确标注“OSV 未覆盖或响应头不含可映射版本，未查询”。结果字段 `fingerprintChecks` 包含产品、版本、匹配包、漏洞列表与 EPSS/KEV；单次最多核对 20 个指纹。指纹来自响应头/横幅，可能被改写或与底层组件不一致，命中结果需人工确认。
  - **配置与暴露面风险识别**（`risks` 数组，字段 `name/address/port/category/level/title/detail`，`level` 为 `critical/high/medium/low/info` 即 紧急/高/中/低/提示，按级别从高到低排序）：
    - TLS 配置：本次握手协商为 TLS 1.0/1.1 判为高风险；协商到 RC4/3DES/DES/EXPORT/NULL/MD5/匿名类弱套件判为中风险（只反映实际协商结果，不主动降级探测旧协议）。
    - 证书：已过期高风险；30 天内到期中风险；主题与签发者相同的自签名证书为低风险提示。
    - 安全响应头：检查 `Content-Security-Policy`、`Strict-Transport-Security`（仅 HTTPS）、`X-Frame-Options`（CSP 含 `frame-ancestors` 时不要求）、`X-Content-Type-Options`、`Referrer-Policy`、`Permissions-Policy`；缺失 CSP/HSTS 判中风险，其余缺失判低风险，同一端口汇总为一条。
    - 疑似高危服务暴露：仅凭响应头/横幅识别，不发认证或业务命令——VNC 远程桌面（任意端口的 `RFB 003.xxx` 握手横幅，如 16900 等自定义端口也能识别）、Redis（`-ERR/-NOAUTH/-DENIED` 等错误横幅）、MongoDB（原生端口 HTTP 提示横幅）、Docker Remote API（`Server: Docker/...` 或 `Api-Version` 响应头；明文为高风险，TLS 为中风险）、Elasticsearch（`X-Elastic-Product` 响应头）、Memcached（11211 端口 `ERROR` 响应），命中为高风险并给出加固建议。
    - 敏感端口开放：23、445、2375/2376、6379、27017/27018、9200/9300、11211、2181、2379、5984、5601、10250、15672、3306、5432、1433、1521、3389、5900/5901 等，若未能确认服务仅作 `info` 级人工核实提示。
    - **公网目标暴露面上调**（目标地址为公网且已在清单中授权放行时）：已确认的高危暴露服务（VNC/Redis/MongoDB/Docker API/Elasticsearch/Memcached）由 `high` 上调为 `critical`（紧急）；旧 TLS 协议（TLS 1.0/1.1）由 `high` 上调为 `critical`；弱加密套件由 `medium` 上调为 `high`；未确认的敏感端口由 `info` 上调为 `medium`。未授权放行的公网目标不会被扫描，而是以 `scope` 类别的范围缺口风险（`high`）持续告警。
  - **生命周期（EOL）核对**（`eolChecks` / `eolUnsupported` / `eolUnknown`）：通过公开接口 endoflife.date 判断产品版本是否已停止维护，覆盖 30+ 产品：nginx、Apache HTTP Server、PHP、OpenSSL、Docker Engine、Apache Tomcat、Redis、MongoDB、Elasticsearch、Memcached、MySQL、MariaDB、PostgreSQL、RabbitMQ、Kafka、Traefik、HAProxy、Envoy、Consul、Vault、Jenkins、GitLab、Grafana、Prometheus、Node.js、Go、Ruby、.NET、Caddy、Rails、Django、Spring Boot、WordPress、Drupal、Joomla（同一端口多个产品分别核对）。版本按最长数字前缀匹配周期（`1.18.0→1.18`、`1.1.1k→1.1.1`、`24.0.7→24.0`）；状态 `eol` / `eol-soon`（90 天内）/ `supported` / `unknown` / `error`；`outdated=true` 表示低于周期最新补丁；EOL 与即将 EOL 汇总进 `risks`。**本机操作系统 EOL**：清单开启本机监听面归属时，Windows 按 build 在 `latest` 中反查周期（`10.0.19045 → 10-22h2`，再退回 `DisplayVersion`），Linux 支持 Ubuntu/Debian；已 EOL 报 `high`（授权范围含公网/对外服务宿主机时 `critical`），detail 带 ESU 扩展支持日期（如 Windows 10 22H2：`2025-10-14` EOL、ESU 至 `2028-10-10`）。识别到产品但版本拿不到 / 未匹配到周期时写入 `eolUnknown` 而不是沉默；OpenSSH、OpenResty、Microsoft IIS、Java、Exchange 未被 endoflife.date 收录，在 `eolUnsupported` 中明确提示并说明原因。单次最多核对 60 项；周期数据在系统临时目录缓存 24 小时。
  - **TLS 旧协议三态探测**（`legacyTlsProbe` 默认 `true`，`legacyTlsProbe: false` 可关）：详见下文专节。结果项 `tlsProbe = { negotiated, tls13, tls12, tls11, tls10, ssl3, ssl2, reason }`；`tls10/tls11` 取值 `enabled` / `refused` / `not-probeable` / `indeterminate`，`ssl2/ssl3` 固定 `not-probeable`。仅旧 TLS 可握手的端口标记 `tlsOnly: "legacy"`。`tls10/tls11 = enabled` 各产出一条 `tls` 风险（协商到的旧协议与另一旧版本不重复计），公网目标仍上调为 `critical`。
  - **本机监听面归属**（清单 `allowLocalSurface: true` 或资产 `localSurface: true`，显式开关）与**漏扫覆盖对比**：详见下文专节。结果顶层新增 `localSurface = { requested, available, source, reason, totals{listeners,all,loopback,specific}, gaps[] }`；开放端口条目可选带 `bind` / `processName` / `service` / `exePath`（仅 `includePaths: true` 时）/ `fileVersion` / `product` / `company`。回环（`127.0.0.1`）监听不再冒充暴露面：非高危服务与敏感端口降为 `info` 并注明「非网络暴露面」；全网卡（`0.0.0.0/::`）的敏感端口内网上调为 `high`（公网 `critical`），detail 附进程/服务（及开启时的路径）。授权清单未覆盖的非回环监听产出 `category: "coverage"`、`level: "medium"` 的「监听面大于授权清单（实际 N 个 / 清单覆盖 M 个）」风险并列入 `localSurface.gaps`（只提示，不自动扫描）。
  - **deepProbe（默认 `false`）**：仅对已由响应头/横幅确认的 Redis、Memcached、Docker Remote API、Elasticsearch 端口各发一次标准只读版本查询（`Redis INFO server`、`Memcached version`、`Docker API GET /version`、`Elasticsearch GET /`），把结果写入 `probeVersion` 并接入指纹/EOL 链；MongoDB 需要二进制 wire protocol（buildInfo）不做探测并写入 warnings。实际发出的查询记录在顶层 `deepProbes` 数组，同时计入连接预算与 `executedChecks`；不做认证、不发畸形包或攻击载荷。
  - **指纹归属多信源与原因分类**：指纹文本源按优先级为 本机二进制（`localSurface` 的进程/产品/文件版本）→ `httpServer`（Server / X-Powered-By / Api-Version 等）→ 横幅 → `probeVersion` → `X-Runtime` → `X-Generator` → `X-AspNet*` → 证书主题/签发者；命中的来源回记在 `fingerprintChecks[].attributionSource`。映射表新增 Rails（`railties`，RubyGems）与 Express（`express`，npm，需响应头带版本）。`fingerprintUnmapped` 每条末尾带原因分类：`[no-osv-ecosystem]`、`[version-not-exposed]`、`[no-intel-source]`（专有商业软件/未收录组件，带进程/产品/归一版本）、`[budget-exceeded]`、`[local-binary]`；Windows 系统进程（svchost/services/lsass 等）归为 OS 组件不在未覆盖清单里重复刷屏；`eolUnknown` 记录识别到产品但拿不到版本/未匹配周期的条目。
  - **Webhook 通知**（可选，`webhook` + 可选 `webhookType` / `webhookSecret` / `webhookAlways`）：仅在 `confirm` 生效且实际扫描后发送；dry-run 只校验参数不发送。默认仅在有新增开放端口、指纹或状态变化、证书 30 天内到期/已过期、EOL 或即将 EOL、范围缺口、高风险或紧急项时推送，`webhookAlways=true` 时每次扫描都推送（巡检日报）。`webhookType` 默认 `auto`，按域名识别企业微信（`qyapi.weixin.qq.com`）、钉钉（`oapi.dingtalk.com`）、飞书（`open.feishu.cn` / `open.larksuite.com`）机器人，其他地址发通用 JSON；内网或自建机器人可用 `webhookType` 显式指定格式。钉钉与飞书支持“加签”密钥（`webhookSecret`，只用于本地计算签名，不写入任何输出）；企业微信与通用 JSON 不支持加签。推送失败不影响扫描结果与退出码，错误记录在 `notification.error` 并在正文提示；返回字段 `notification = { attempted, sent, type, reasons, error }`，`reasons` 列出本次推送的原因；通用 JSON 新增 `scopeGaps` 字段。**隐私：无论是否开启 `includePaths`，Webhook 载荷与 `notification.reasons` 永不包含 `exePath`（推送前会剥离路径，测试有断言）。**实际发送前建议先用测试群验证机器人关键词/加签设置。
- `asset_inventory(path, output?, format?)`：从授权范围清单与巡检历史快照**导出资产清单**（`csv` 默认 / `json` / `md`），包含资产名称、目标、地址、端口、协议、HTTP 状态、服务指纹、TLS 证书主题与到期、状态、首次发现、最近发现时间。只读取本地文件并写一个导出文件，**不发起任何网络请求**。尚无巡检快照时导出登记资产并标记“未扫描”；公网未授权的范围缺口会以“未扫描（公网未授权）”行列入台账；授权过期仍可导出历史结果，但会给出提醒。CSV 带 UTF-8 BOM，并对以 `= + - @` 开头的单元格做防公式注入处理。
- `asset_dashboard(path, output?)`：从授权范围清单与本地巡检历史快照生成**单文件离线趋势看板 HTML**（内联 SVG 图表、深色模式、打印友好、无任何外部资源，不发起任何网络请求）：开放端口走势、风险等级堆叠趋势（紧急/高/中/低）、最近一次变化、快照时间线（新增/关闭/变化、EOL、范围缺口、公网目标）、端口生命周期表（首次/最近发现、持续开放/最近新增/最近关闭、出现次数与指纹变化）；如最近一次巡检存在范围缺口或公网目标会显著提示。旧版本（v0.12 及更早）没有 `summary` 的快照会按端口结果兼容统计并标注“早期快照”。`output` 省略时写到授权清单同目录 `<清单名>-dashboard.html`；尚无巡检快照时会提示先执行巡检。至少有一次巡检快照后可用。

版本表达语义（`package.json`）：
- 精确版本、`^`、`~`、`=` 前缀：按声明的版本（下界）查询。
- `>=1.2.3`、`>1.2.3`、`>=1.2.3 <2.0.0` 等范围声明：抽出下界版本查询，并在 `meta.rangeDeps`、摘要与报告「范围声明（按下界版本查询）」中逐条标注。
- `*`、`latest`、`x`、`1.x`、空声明：无法定位实际版本，列入 `skipped`，摘要追加提示「范围声明无法定位实际版本，请扫描同目录 lockfile」。
- `workspace:`、`link:`、`file:`、`portal:`、`catalog:`：本地/工作区包，记入 `meta.localDeps`，不查询 OSV，也不污染 `skipped` 计数。
- `git+…`、`https://…tgz`、`github:`、`npm:` 别名等非 registry 来源：列入 `skipped` 并标注「非 registry 版本，不在 OSV 坐标覆盖内」。
- 扫描 `package.json` 时若同目录存在 `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`，会在 `meta.suggestion`、摘要与报告中提示「建议改扫它以获得实际安装版本与传递依赖」。

## 推荐的修复流程

1. 调用 `vuln_fix({ path })`（dry-run），查看计划与命令，特别是标记“跨大版本需回归测试”的依赖。
2. 用户确认后调用 `vuln_fix({ path, apply: true })`；npm 项目可加 `install: true` 同时安装并更新 lockfile。
3. 查看返回的 `afterVulnerable / afterVulnCount / remaining`：为零即清零；残留项会列出，需人工处理。
4. 若已安装依赖（存在 `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` / `Cargo.lock` / `go.mod`），再对 lockfile 扫一遍：清单只能看到直接依赖，传递依赖的漏洞（如 express 带进来的 `qs`、pnpm 项目里 `zod@3.25.76`）只有 lockfile 才能看到；lockfile 扫描结果的命中项会直接给出 `parents`（引入方）、`commands`（包管理器升级命令）与 `overrideTemplate`（依赖覆盖片段）。
5. 建议操作前先 `git commit`，安装后跑一遍项目测试。

> `vuln_fix` 只改 `package.json` / `requirements*.txt`，不直接改任何 lockfile（npm / pnpm / yarn / Cargo / go.mod 全部拒绝并给出对应命令）；lockfile 里的传递依赖漏洞请按扫描结果给出的 `parents` 找到引入方、用 `commands` 升级（npm：`npm audit fix` / 升级父依赖；pnpm：`pnpm update <pkg>` 或 `pnpm.overrides`；yarn：`yarn up` / `resolutions`；Cargo：`cargo update -p`；Go：`go get`），由包管理器生成新的 lockfile。

## 授权范围清单示例

演示文件见 `examples/authorized-scope.local-demo.json`（只扫描本机 `127.0.0.1` 的 80/443/8080 端口）：

```json
{
  "scope": "本机回环地址巡检（插件演示）",
  "authorizedBy": "资产所有者本人（本机演示）",
  "authorizationRef": "DEMO-LOCAL-2026-001",
  "validFrom": "2026-01-01",
  "validUntil": "2027-12-31",
  "allowPublicTargets": false,
  "assets": [
    { "target": "127.0.0.1", "name": "本机回环地址", "ports": [80, 443, 8080] }
  ]
}
```

推荐流程：先用 `node bin/vuln-hunter.mjs scope <清单>` 或 `asset_scan` 不带 `confirm` 的 dry-run 预检，确认目标分类（内网/公网/范围缺口）、端口与有效期 → 人工确认授权 → 再用 `confirm: "<authorizationRef>"` 执行；可加 `output` 写出 Markdown 报告或 `.html` 巡检卡片，`history` 默认 `true` 会写入历史快照与摘要并对比上次结果。`ports` 省略时默认 `[80, 443, 22, 8080, 8443]`。

**公网目标与范围缺口**：`allowPublicTargets` 默认 `false`。清单里出现公网 IP（或域名解析到公网地址）但未获放行时，它**不会被扫描**，也不会让整份清单报错作废，而是：

1. 列入返回字段 `scopeGaps`（`reason: "public-not-authorized"`，`level: "high"`），正文、dry-run、Markdown「范围缺口」章节、HTML 卡片红色提示条、趋势看板顶部提示与 `asset_inventory` 台账都会显式标出；
2. 作为 `category: "scope"` 的高风险项进入 `risks`，并触发 Webhook 推送；
3. 其余已授权目标照常扫描，历史快照的 `summary.scopeGaps` 记录缺口数量，方便看板持续追踪。

确认授权范围确实覆盖该公网地址后，只需在该资产上显式放行（最小授权）并复扫：

```json
{
  "assets": [
    { "target": "10.0.0.5", "name": "内网应用", "ports": [80, 443] },
    { "target": "149.0.0.28", "name": "边界主机", "ports": [16900], "allowPublic": true }
  ]
}
```

放行后该目标会标记 `isPublic: true`，其上的已确认高危暴露服务（VNC/Redis/MongoDB/Docker API/Elasticsearch/Memcached）与旧 TLS 协议会从 `high` 上调为 `critical`（紧急），弱加密套件上调为 `high`，未确认的敏感端口由 `info` 上调为 `medium`。也可在清单级设置 `"allowPublicTargets": true` 放行全部公网目标（风险提示与资产级相同，但授权面更大，不推荐）。

## 本机监听面归属、TLS 旧协议三态探测与 deepProbe

### 本机监听面归属（`allowLocalSurface` / `localSurface`）

默认关闭，必须显式开启（读取宿主进程表与端口扫描是两类不同的权限）。开启后 `asset_scan` 采集本机监听端口 → 进程/服务/文件版本，合并到开放端口条目，并与授权清单做覆盖对比：

```json
{
  "scope": "本机暴露面归属（演示）",
  "authorizedBy": "资产所有者本人",
  "authorizationRef": "LOCAL-SURFACE-001",
  "validFrom": "2026-01-01",
  "validUntil": "2027-12-31",
  "allowLocalSurface": true,
  "assets": [
    { "target": "127.0.0.1", "name": "本机（含监听面归属）", "ports": [8080, 16900] }
  ]
}
```

- 开关：清单级 `"allowLocalSurface": true` 或资产级 `"localSurface": true`（只对开启该开关的目标合并本机进程信息）。
- 采集方式：Windows 调用自带脚本 `scripts/local-listeners.ps1`（`Get-NetTCPConnection -State Listen` + `Get-Process` + `(Get-Item $path).VersionInfo` + `Win32_Service` 映射，PowerShell 把 JSON 写到临时文件再由插件读取，兼容受限沙箱下子进程 stdout 不可用的情形）；Linux 优先 `ss -H -ltnp`，缺失时用 `/proc/net/tcp*` inode 反查纯 Node 降级；macOS 用 `lsof -nP -iTCP -sTCP:LISTEN`。任何一步失败都只会得到 `localSurface = { available: false, reason: "…" }`，不会中断扫描。
- 旁路文件模式（采集被沙箱/权限拦截时）：在本机手动执行
  ```bash
  # Windows（脚本已带 UTF-8 BOM，兼容 PowerShell 5.1；若执行策略限制可加 -ExecutionPolicy Bypass）
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/local-listeners.ps1 -OutFile local-listeners.json
  # Linux / macOS
  bash scripts/local-listeners.sh local-listeners.json
  ```
  然后在授权清单里设置 `"localListenersPath": "local-listeners.json"`（资产级或清单级，相对路径相对于授权清单所在目录）。文件可以是纯监听数组，或 `{ "os": {…}, "listeners": [...] }`（后者还会带上操作系统 EOL 核对）。
- 监听记录归一化：按端口只保留绑定最宽的一条（`0.0.0.0`/`::` > 具体网卡地址 > `127.*`/`::1`），`bind` 取值 `all` / `specific` / `loopback`；`totals` 给出 去重端口数 / 全网卡 / 回环 / 指定地址 四类计数。示例夹具 `examples/fixtures/local-listeners.json`（本机实测 77 条：全网卡 32 / 回环 43 / 指定地址 2；16900 端口归属 `BarRemoteSrv`，版本 `2018,07,17,1`）。
- 风险语义：回环端口降级为 `info` 并说明「非网络暴露面」（已知高危暴露服务保留等级并注明）；全网卡敏感端口在现有等级上一档（内网 `high`、公网 `critical`）并附进程/服务；授权清单未覆盖的非回环监听产出 `coverage` 类 `medium` 风险「监听面大于授权清单（实际 N 个 / 清单覆盖 M 个）」，只提示，**不会自动扫描清单外端口**。
- 隐私：`exePath`（可能含用户名）默认不进入 JSON 结果与文件报告，仅 `includePaths: true` 时带出，且**永不进入 Webhook 载荷与历史快照**；本机文件版本会用于 OSV 未覆盖分类（`no-intel-source` / `local-binary`）与开源组件 EOL（如 `nginx.exe` → nginx）。Windows 系统进程由操作系统 EOL 统一覆盖。

### TLS 旧协议三态探测（为什么不能只靠一次握手）

本机实测（Node 24 / OpenSSL 3.x 与 Node 22 / OpenSSL 3.5 一致）：只设置 `minVersion: 'TLSv1'` 的客户端握手**不会真正提供 TLS 1.0/1.1**，在 OpenSSL 3.x 默认安全级别下这属于空操作；直接锁 `minVersion=maxVersion='TLSv1'` 会报 `ERR_SSL_NO_PROTOCOLS_AVAILABLE`（客户端根本没发出握手）。必须**同时**锁定版本区间并传入 `ciphers: 'ALL:eNULL@SECLEVEL=0'`，客户端才会真正发出旧协议 ClientHello：对只支持 TLS 1.2/1.3 的服务器会收到 `ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION`（`refused`，正面证据）；对启用 TLS 1.0/1.1 的服务器会握手成功（`enabled`）。

`asset_scan` 对每个已确认支持 TLS 的端口额外做 TLS 1.0 / 1.1 两次只读握手（`legacyTlsProbe` 默认 `true`，计入连接预算与 `executedChecks`，预算不足时标 `not-probeable` 并注明原因），结果写入端口条目 `tlsProbe`：

| 观测 | 判定 |
| --- | --- |
| 握手成功 | `enabled`（TLS 1.0/1.1 各产出一条 `tls` 风险，公网为 `critical`） |
| `ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION`（或消息含 `alert protocol version`） | `refused`（服务器明确拒绝，不产生风险） |
| `ERR_SSL_NO_PROTOCOLS_AVAILABLE` / `ERR_TLS_INVALID_PROTOCOL_VERSION` | `not-probeable`（客户端未提供该协议，不能当成“已禁用”） |
| 超时 / 连接重置 / 握手前被关闭 / 其它 TLS 错误 | `indeterminate`（未判定） |
| SSLv2 / SSLv3 | 固定 `not-probeable`（Node/OpenSSL 3.x 无法发起，需外部工具覆盖） |

- `tls12` / `tls13` 仅记录本次正常协商结果（协商到的为 `enabled`，另一个为 `unknown`，不做额外握手）。
- 只支持旧 TLS 的服务（现代握手失败、只有 TLS 1.0/1.1 可握手）不会再被误判成 `tcp`/横幅：端口记 `protocol: "https"`、`tlsOnly: "legacy"` 并触发旧协议风险。
- 正常协商得到的 `tlsProtocol` / `tlsCipher` 仍用于弱协议/弱套件判断；`@SECLEVEL=0` 只用于版本探测握手，不用于套件判定，避免把客户端主动降级误读成服务器弱套件。

### deepProbe（只读协议级版本查询，默认关闭）

`deepProbe: true` 时，仅对已由响应头/横幅确认的 Redis（`INFO server` → `redis_version`）、Memcached（`version`）、Docker Remote API（`GET /version` → `ServerVersion`）、Elasticsearch（`GET /` → `version.number`）各发一次标准只读版本查询，结果写入 `probeVersion` 并进入指纹/EOL 链（例如 `Redis 4.0.14` 自动核对 `redis` 生命周期）；MongoDB 需要二进制 wire protocol，不做探测并写入 warnings。实际请求记录在 `deepProbes`，计入连接预算；不做认证、不发畸形包、不做目录爆破。默认 `false` 时除基础 `HEAD /` 外不发送任何协议级请求。

## 定时巡检、常驻与趋势看板

插件在 dsh 内为按需调用工具；命令行脚本 `scripts/asset-watch.mjs` 与 `asset_scan` 共用同一套逻辑与历史快照，提供**一次性巡检、常驻循环、注册系统定时任务**三种运行方式（零依赖，Node.js 18+）：

```bash
# 1) 一次性巡检（可写报告/卡片 + 更新趋势看板）
node scripts/asset-watch.mjs examples/authorized-scope.local-demo.json \
  --confirm DEMO-LOCAL-2026-001 \
  --output ../asset-scan-card-demo.html \
  --dashboard --dashboard-output ../asset-dashboard-demo.html \
  --fail-on-new

# 2) 常驻循环：每 15 分钟巡检一次，Ctrl+C 停止；每轮重新读取授权清单（改范围/加 allowPublic 无需重启）
node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> --watch --every 15m --dashboard

# 3) 注册系统定时任务（Windows 计划任务 / Linux crontab / macOS launchd），开机后由系统调度
node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> --install-task --every 15m --dashboard
node scripts/asset-watch.mjs <授权清单.json> --task-status --task-name vuln-hunter-watch-<清单名>
node scripts/asset-watch.mjs <授权清单.json> --uninstall-task --task-name vuln-hunter-watch-<清单名>
node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> --print-task --every 15m   # 只预览不注册
```

- `--confirm` 必填（预览/注册定时任务同样需要），必须与清单中的 `authorizationRef` 完全一致才会发包；不带 `--confirm` 直接退出。
- `--output` 写出报告：`.md` 为 Markdown，`.html` 为单文件 HTML 巡检卡片；`--no-history` 不写快照、不对比；`--fail-on-new` 一次性运行发现新增开放端口时以退出码 2 结束；`--json` 输出结构化 JSON。
- `--watch` / `--every <间隔>` / `--max-runs <N>`：`--every` 支持 `s/m/h/d` 单位（如 `30s`、`15m`、`1h`、`1d`，最小 `1s`，默认 `30m`）；`--max-runs` 用于限制轮数/调试。常驻模式启动前先做 dry-run 预检（清单/有效期/Webhook 参数有问题立即退出），运行中单轮失败只记录日志并在下一轮重试；`--json` 时每轮输出一行 JSON（控制日志走 stderr）。常驻正常停止退出码 0。
- `--install-task` 按当前平台注册系统定时任务：Windows 使用 `schtasks`（`MINUTE`/`HOURLY`/`DAILY` 自动换算，`--task-time HH:MM` 仅在按天触发时使用）；Linux 写入当前用户 `crontab`；macOS 写入 `~/Library/LaunchAgents/` 并通过 `launchctl` 加载。默认任务名为 `vuln-hunter-watch-<清单名>`，可用 `--task-name` 自定义。任务命令默认附带 `--dashboard`（每次巡检后刷新趋势看板），不需要时加 `--no-dashboard`。注意：定时任务不继承当前终端的环境变量，Webhook 地址/密钥需通过 `--webhook` / `--webhook-secret` 传给脚本（会写入任务定义，请注意访问权限）；授权过期后任务每轮会失败一次并持续重试，更新清单有效期或删除任务即可。
- 趋势看板：
  - `--dashboard` 在每次巡检后生成/更新 `<清单名>-dashboard.html`（可用 `--dashboard-output` 指定路径）；dsh 内可用 `asset_dashboard(path, output?)` 工具，或 CLI `node bin/vuln-hunter.mjs dashboard <授权清单> [--output 看板.html]` 单独生成。
  - 看板是**单文件离线 HTML**（内联 SVG 图表，无任何外部资源，支持深色模式与打印）：开放端口趋势折线图、风险等级（紧急/高/中/低）堆叠柱状趋势、最近一次变化（新增/关闭/指纹变化）、快照时间线（新增/关闭/变化、EOL、范围缺口、公网目标）、端口生命周期表（首次/最近发现、持续开放/最近新增/最近关闭、出现次数与指纹变化）；顶部对范围缺口与公网目标显著提示。
  - 单次 HTML 巡检卡片与 Markdown 报告也会内嵌「巡检趋势」段落（最近 12 次摘要 + 迷你趋势图），不再只是孤立的一次性快照。
  - 历史快照最多保留 30 次；v0.12 及更早版本只存了端口结果、没有 `summary`，看板会兼容统计端口数并标注“早期快照”。
- Webhook 推送（可选）：
  - `--webhook <URL>`：巡检完成后推送；默认只在有新增端口、指纹/状态变化、证书 30 天内到期、EOL、范围缺口、高风险或紧急项时发送，`--webhook-always` 改为每次都发（巡检日报）。
  - `--webhook-type auto|wecom|dingtalk|feishu|generic`：默认 `auto` 按域名自动识别平台；内网/自建机器人可显式指定。
  - `--webhook-secret <密钥>`：钉钉或飞书机器人“加签”密钥（企业微信不支持，请勿传）。
  - 企业微信发 `markdown` 消息；钉钉发带标题的 `markdown` 消息（支持加签）；飞书发 `interactive` 卡片（支持加签）；其他地址发通用 JSON（含 `event`、`authorizationRef`、`newPorts`、`changed`、`risks`、`eol`、`scopeGaps`、`reasons`、`markdown` 等字段）。
  - 示例：
    ```bash
    node scripts/asset-watch.mjs examples/authorized-scope.local-demo.json --confirm DEMO-LOCAL-2026-001 \
      --webhook "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=<机器人 key>" --fail-on-new
    ```
  - 钉钉/飞书机器人若启用了“自定义关键词”，请把关键词设为 `资产巡检` 或 `漏洞`；启用“加签”时用 `--webhook-secret`，或改用环境变量 `VULN_HUNTER_WEBHOOK_URL` / `VULN_HUNTER_WEBHOOK_SECRET` 传入（推荐，避免密钥出现在命令行历史中；注册定时任务时会写入任务定义并打印提醒）。推送失败不影响本轮巡检结果与退出码，失败原因写入输出的 `notification.error` 并在正文提示。
- 退出码：`0` 正常（含无变化、常驻正常停止）、`1` 执行失败（如授权过期、参数错误）、`2` 有新增开放端口（仅一次性运行且 `--fail-on-new`）。

手工注册 Windows 计划任务的替代示例（工作日 09:00 巡检并追加日志，适合需要自定义重定向或执行时间时）：

```powershell
schtasks /Create /SC WEEKLY /D MON,TUE,WED,THU,FRI /ST 09:00 /TN "VulnHunter-AssetWatch" /F /TR "cmd /c cd /d <插件目录的绝对路径> && node scripts\asset-watch.mjs <授权清单.json 的绝对路径> --confirm <授权编号> --output <报告路径>\asset-watch-report.md --dashboard --dashboard-output <报告路径>\asset-dashboard.html --fail-on-new >> <报告路径>\asset-watch.log 2>&1"
```

查看任务：`schtasks /Query /TN "VulnHunter-AssetWatch" /V /FO LIST`；删除任务：`schtasks /Delete /TN "VulnHunter-AssetWatch" /F`。授权到期后定时任务会失败（退出码 1），需更新授权清单有效期或删除任务。

## 风险优先级怎么排

数据来源（均为公开、免费、无需 key）：

- **OSV**：漏洞本身（编号、严重度、修复版本）。
- **EPSS**（FIRST）：该 CVE 未来 30 天内被实际利用的概率，0~1，每天更新。
- **CISA KEV**：已被真实攻击利用的漏洞目录；首次使用会下载并缓存到系统临时目录，24 小时内复用。

排序规则：**在 KEV 中 > 严重度 > EPSS > 编号**。每个漏洞附加字段：`cves`、`epss`、`epssPercentile`、`inKev`。某项数据取不到时保持为空字符串 / `false`，不会让整个查询失败。

## 命令行（CLI）与 CI 门禁

不装 dsh 也能用：`bin/vuln-hunter.mjs` 是独立命令行入口，零 npm 依赖，Node.js 18+ 直接运行（`git clone` 后在插件目录执行）：

```bash
node bin/vuln-hunter.mjs --help
node bin/vuln-hunter.mjs scan package-lock.json --fail-on high        # 扫描并做门禁
node bin/vuln-hunter.mjs scan pnpm-lock.yaml --format json           # 支持 pnpm / yarn.lock / Cargo.lock / go.mod
node bin/vuln-hunter.mjs scan . --format sarif --output vuln-hunter.sarif --fail-on kev
node bin/vuln-hunter.mjs report package.json --output vuln-report.md
node bin/vuln-hunter.mjs lookup npm lodash 4.17.20 --format json
node bin/vuln-hunter.mjs fix package.json                             # dry-run 修复方案
node bin/vuln-hunter.mjs fix package.json --apply --install           # 确认后执行
node bin/vuln-hunter.mjs inventory examples/authorized-scope.local-demo.json --format csv --output assets.csv
node bin/vuln-hunter.mjs scope examples/authorized-scope.local-demo.json
node bin/vuln-hunter.mjs dashboard examples/authorized-scope.local-demo.json --output asset-dashboard.html
node bin/vuln-hunter.mjs selftest
```

> 如果在项目里用 `npm install github:eba-boop/dsh-plugin-vuln-hunter` 安装，或 `npm link` 本目录，也可以直接用 `vuln-hunter <命令>`；在别的仓库里临时用可写 `npx --yes github:eba-boop/dsh-plugin-vuln-hunter scan package-lock.json --fail-on high`。npm 包只包含运行所需文件（约 11 个文件、168 KB，含 `scripts/local-listeners.ps1` / `.sh`），不含 `examples/` 自检夹具；要跑 `selftest` 请在 `git clone` 的完整仓库目录中执行。

- `scan <清单|目录>`：`<清单>` 可以是文件，也可以是目录（按 `package-lock.json` → `pnpm-lock.yaml` → `yarn.lock` → `npm-shrinkwrap.json` → `package.json` → `Cargo.lock` → `go.mod` → `requirements.txt` 顺序自动选择）。支持 `package.json`、`package-lock.json` / `npm-shrinkwrap.json`、`pnpm-lock.yaml` / `.yml`（v6/v9）、`yarn.lock`（v1/berry）、`Cargo.lock`、`go.mod`、`requirements*.txt`。`--format text|json|md|sarif` 选输出格式（默认 `text`；`json` 含 `meta`：lockfile 版本、直接/传递/本地包数量、本地包列表、范围声明、改扫提示等），`--output <文件>` 写文件，`--fail-on` 做门禁，`--ignore` / `--no-ignore` 控制忽略清单。
- `report <清单>`：生成 Markdown 报告（默认写到清单同目录 `vuln-report-时间戳.md`，`--output` 指定路径，需以 `.md` 结尾），支持与 `scan` 相同的 `--fail-on` / `--ignore` / `--no-ignore`。
- `lookup <生态> <包> <版本>`：单组件查询，`--format text|json`。
- `fix <清单>`：默认 dry-run；`--apply` 才改写清单（先备份 `.bak-时间戳`）；`--install` 仅 npm 且需配合 `--apply`；`--json` 输出结构化结果。
- `inventory <授权清单>`：导出资产台账（`csv` 默认 / `json` / `md`），不发起任何网络请求；公网未授权的范围缺口会标记为“未扫描（公网未授权）”。
- `scope <授权清单>`：只做本地检查，列出可扫描目标与分类（内网/回环、公网已授权、域名）、公网未授权的范围缺口、计划连接数（含 TLS 旧协议探测的估算：443/8443/9443 等常见 TLS 端口 +2 次握手；实际执行受 1200 次总预算约束）与有效期状态；`--json` 输出结构化结果。
- `dashboard <授权清单>`：读取本地历史快照生成单文件离线趋势看板 HTML（`--output` 指定路径，默认 `<清单名>-dashboard.html`）；`--json` 输出结构化结果；不发起任何网络请求。
- `selftest`：运行 34 项自检（额外参数原样透传给 `scripts/selftest.mjs`）。

### 门禁 `--fail-on` 与退出码

`--fail-on` 取值：`kev`（仅 CISA KEV 已利用漏洞）、`critical`、`high`、`medium`、`low`（不低于该严重度的漏洞）、`any`（任意漏洞）。忽略清单生效后仍有漏洞命中时，进程退出码为 **2**；未命中为 **0**；参数错误或执行失败为 **1**。门禁结论同时写入 stderr，并在文本 / Markdown 输出中追加一行结论。

### 忽略清单（.vuln-hunter-ignore.json）

默认自动读取清单同目录的 `.vuln-hunter-ignore.json`（`--ignore <文件>` 指定其他路径，`--no-ignore` 关闭）：

```json
{
  "ignore": [
    { "id": "GHSA-jpcq-cgw6-v4j6", "reason": "仅内网演示工具使用，已评估不可达", "expires": "2027-01-31" },
    "CVE-2021-23337"
  ]
}
```

- `id` 可写 GHSA/OSV 编号、CVE 或别名；`reason` 为忽略原因；`expires` 可选（`YYYY-MM-DD`），**到期后自动恢复告警/门禁**，并在 stderr 提示“已过期（已恢复生效）”。
- 也支持直接写字符串数组 `["GHSA-...", "CVE-..."]`。
- 被忽略的漏洞不计入门禁；JSON 输出保留在 `ignored` 与 `expiredIgnores`，文本输出追加“已按忽略清单忽略 N 条漏洞”，Markdown 报告新增「已忽略的漏洞（忽略清单）」章节；SARIF 只输出未忽略的问题，避免 Code Scanning 重复告警。

### 在 GitHub Actions 里做依赖门禁

本仓库的 `.github/workflows/ci.yml` 会自动运行 34 项自检和 CLI 冒烟测试（含 SARIF 生成与门禁退出码断言）；`.github/workflows/security.yml` 额外运行依赖门禁 + Semgrep + Gitleaks + Trivy 并把 SARIF 上传到 Code Scanning（见下节）。在自己的项目里接入示例（把本插件仓库放在 `tools/dsh-plugin-vuln-hunter` 子目录，或用 `npx`）：

```yaml
name: dependency-gate
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # 上传 SARIF 到 Code Scanning 需要
jobs:
  vuln-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - name: Scan & gate
        run: node tools/dsh-plugin-vuln-hunter/bin/vuln-hunter.mjs scan package-lock.json --format sarif --output vuln-hunter.sarif --fail-on high
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: vuln-hunter.sarif
```

门禁步骤失败（退出码 2）会让 PR 检查变红并在日志里列出命中条目；`if: always()` 保证即使门禁失败也把 SARIF 结果上传到 Security → Code scanning，在 PR 的 Files changed 里直接看到漏洞位置与修复版本。私有仓库上传 SARIF 需要启用 GitHub Advanced Security。`--fail-on` 建议从 `high` 起步，把 `--fail-on kev` 作为最严格的一档。

### 本仓库的 GitHub 安全流水线与依赖升级

- `.github/workflows/security.yml`（推送、PR、手动触发）：
  - `dependency-gate`：运行 `vuln-hunter scan package.json --format sarif --fail-on high`，命中 HIGH / CRITICAL / KEV 时直接门禁失败；SARIF 上传 Code Scanning（category `vuln-hunter`）。
  - `code-scan`：Semgrep（`p/default`，SAST）、Gitleaks（密钥扫描）、Trivy（文件系统漏洞与配置错误，仅 HIGH/CRITICAL）分别生成 SARIF 并上传（category 分别为 `semgrep`、`gitleaks`、`trivy`）。三个扫描器对发现项只报告、不阻断合并（后续可按需收紧）；`examples/` 是故意含漏洞的演示夹具，已从 Semgrep 与 Trivy 扫描范围排除，避免噪音。
  - 工作流里的 Action 全部固定到 40 位提交 SHA（行尾注释标明版本），防止标签被人为移动带来的供应链风险。
  - Fork 提交的 PR 没有 `security-events: write` 权限，上传步骤会自动跳过，不会让外部贡献者的检查变红。
- `.github/dependabot.yml`：GitHub 原生 Dependabot 每周检查 `github-actions` 与 `npm` 依赖并自动提升级 PR（带 7 天冷却期与分组）。目前本插件无运行时依赖，主要自动升级工作流里固定的 Action SHA。若更偏好 Renovate，可添加 `renovate.json` 并安装 Renovate App，二者选其一即可。
- 安全告警统一在仓库的 **Security → Code scanning** 查看，PR 的 Files changed 会直接标出问题行。

## 自检

```bash
node scripts/selftest.mjs
```

共 34 项：7 个工具注册与调用、OSV/EPSS/KEV 真实查询、清单与 lockfile 扫描、报告、修复 dry-run/apply、授权扫描预检/拒绝越界/真实探测、快照对比、资产导出、指纹与 HTML 卡片、配置暴露面风险与 EOL 核对、独立 CLI 与 CI 门禁（SARIF / `--fail-on` / 忽略清单生效与过期恢复）、Webhook 通知（企业微信/钉钉加签/飞书卡片/通用 JSON/dry-run 不推送/失败降级）、范围缺口闭环与公网暴露风险上调（含 VNC 横幅识别）、趋势看板（多快照 SVG 图表/旧快照兼容/卡片内嵌趋势）、常驻巡检循环与系统定时任务预览（`--watch` / `--print-task` / CLI `scope` 与 `dashboard`）、pnpm-lock v9/v6 解析、yarn.lock v1/berry 解析、Cargo.lock 与 go.mod 解析、lockfile 只读增强（引入方/建议命令/覆盖片段）与 `vuln_fix` 对 5 种 lockfile 一律拒绝且不改盘、版本表达语义与同目录 lockfile 提示（[14]）、截断排序与大小写去重、**TLS 旧协议三态探测**（[31]：旧协议服务器 enabled 且 2 条 tls 风险 / 现代服务器 refused / 仅 TLS1.0 标 legacy / NO_PROTOCOLS 归类 not-probeable）、**本机监听面归属与 OS EOL**（[32]：77/32/43/2、16900 BarRemoteSrv、回环降级 info、全网卡敏感端口上调 high、覆盖风险、降级路径、includePaths 与 Webhook 不含 exePath、Windows 10 22H2 已 EOL + ESU）、**指纹归属多信源与 deepProbe**（[33]：Express/Rails/WordPress 多信源与 attributionSource、原因分类、假 Redis INFO → Redis 4.0.14 → EOL、默认关闭不发协议查询）、**EOL 白名单与 OS 周期匹配**（[34]：EOL_RULES 全部 slug 已校验、matchEolCycle 语义回归、Windows build/DisplayVersion 回退）。夹具位于 `examples/fixtures/`（`pnpm-v9`、`pnpm-v6`、`yarn-v1`、`yarn-berry`、`cargo`、`go`、`local-listeners.json`、`legacy-tls/` 自签测试证书）。

## 边界

除本地查询外，`asset_scan` / `asset-watch.mjs` 配置了 `webhook` 时会向你指定的地址发送一条包含巡检摘要的 HTTP POST（仅在 `confirm` 生效并实际扫描后）；不会向未配置的第三方地址发送数据。只读取本地清单、只查询公开情报（OSV、EPSS、CISA KEV、endoflife.date）；除用户确认后的 `vuln_fix apply`（改写清单、可选 npm install）、`vuln_report` / `asset_scan`（写 .md / .html）、`asset_scan` 历史快照（写 `.vuln-hunter-history/*.json`）、`asset_inventory`（写导出文件）、`asset_dashboard`（写趋势看板 .html）以及 `asset-watch.mjs --install-task/--uninstall-task`（注册/删除当前用户的系统定时任务）外不改动任何文件或系统配置。依赖扫描侧：**零 npm 依赖**，所有 lockfile（npm、pnpm、yarn、Cargo、go.mod）均由内置窄解析器只读解析，不执行 `pnpm` / `yarn` / `cargo` / `go` / `mvn` 等外部包管理器命令；`lockfile` 命中项的 `parents` / `commands` / `overrideTemplate` 仅为只读提示（反查自本地 lockfile 与 OSV 修复版本），不会写入任何文件；`vuln_fix` 仅改写 `package.json` 与 `requirements*.txt`，对任何 lockfile 一律拒绝（磁盘文件 mtime 不变）。`pom.xml` 的父继承 / `${properties}` / BOM `dependencyManagement` 无法在不引入依赖的前提下可靠解析，因此未支持 `pom.xml`、`go.sum`（同一模块多版本哈希行易被误判为多实例）、`composer.lock`、`Gemfile.lock`；`package.json` 的范围声明（`>=` / `>`）按下界查询、`*` / `latest` 等无法定位实际版本的只能跳过，真实安装版本请扫描同目录 lockfile。`asset_scan` 仅对授权范围清单内的目标做非侵入式连通性、响应头与指纹识别，且需要 `confirm` 与授权编号一致才会发包；不扫描范围外目标，不验证或利用漏洞，不发送攻击载荷，不发送认证或业务命令。公网目标默认不扫描，只作为“范围缺口”提示；只有显式 `allowPublic` 放行后才会扫描并按暴露面上调风险等级；该上调是启发式排序，不改变“结果仅代表扫描时间点指纹”的事实，不能替代人工核实或渗透测试。未命中漏洞不代表绝对安全，开放端口也不代表存在漏洞，服务指纹版本可能被改写或与底层组件不一致；配置与暴露面风险基于协商到的 TLS 参数、证书、响应头与横幅自动判断，属于启发式提示，可能受反向代理或认证网关影响；TLS 旧协议检测采用逐版本锁定 + `@SECLEVEL=0` 的只读握手三态判断，TLS 1.2/1.3 仅记录本次正常协商结果（另一个版本为 `unknown`）；SSLv2/SSLv3 无法由 Node/OpenSSL 3.x 发起握手，固定标注 `not-probeable`；`not-probeable` 与 `indeterminate` 都表示未判定，不代表已禁用或安全；握手结果受中间设备、SNI 与服务器配置影响，必要时用 `openssl s_client -tls1` 等工具人工复核。EOL 数据仅覆盖 endoflife.date 收录的产品（30+ 产品与 Windows/Ubuntu/Debian 操作系统；OpenSSH/IIS/Java/Exchange 未收录并在 `eolUnsupported` 说明），无法判断的条目进入 `eolUnknown`；发行版回移补丁与厂商扩展支持需以实际支持策略为准；趋势看板与历史对比仅基于本地快照，最多保留 30 次，早期快照缺少摘要时只统计端口数。本机监听面归属（`allowLocalSurface`/`localSurface`）为显式开关：会读取本机监听端口、进程名、服务名与文件版本（`includePaths: true` 才带 `exePath`，且 `exePath` 永不进入 Webhook 载荷与历史快照）；回环监听不计为网络暴露面，清单外监听只作 `coverage` 覆盖提示、不自动扫描。`deepProbe` 默认关闭，开启后只发送各协议的只读版本查询（`Redis INFO server`、`Memcached version`、`Docker GET /version`、`Elasticsearch GET /`），不做认证或协议模糊测试。`scripts/local-listeners.ps1`（Windows）与 `scripts/local-listeners.sh`（Linux/macOS）是仅有的旁路采集脚本，采集失败一律降级为 `localSurface.available=false`。
