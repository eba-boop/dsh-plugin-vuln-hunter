# 更新日志

## v0.15.0

- **TLS 旧协议三态探测**（`legacyTlsProbe` 默认 `true`）：
  - 修复旧实现缺陷：Node 24 / OpenSSL 3.x 默认安全级别下，仅设置 `minVersion: 'TLSv1'` 并不会真正发出 TLS 1.0/1.1 握手（客户端会报 `ERR_SSL_NO_PROTOCOLS_AVAILABLE`），导致 `WEAK_TLS_PROTOCOLS` 分支实际为死代码、报告 TLS 段一片干净属于假象。现在对每个已确认支持 TLS 的端口额外做 TLS 1.0 / TLS 1.1 两次**锁定版本 + `ciphers: 'ALL:eNULL@SECLEVEL=0'`** 的只读握手，结果写入端口条目 `tlsProbe = { negotiated, tls13, tls12, tls11, tls10, ssl3, ssl2, reason }`。
  - 三态判定：`enabled`（握手成功，TLS 1.0/1.1 各产出一条 `tls` 风险，公网 `critical`、内网 `high`）；`refused`（`ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION`，服务器明确拒绝，属正面证据，不产风险）；`not-probeable`（`ERR_SSL_NO_PROTOCOLS_AVAILABLE` / `ERR_TLS_INVALID_PROTOCOL_VERSION` / 预算不足 / `legacyTlsProbe=false`，客户端未提供该协议，绝不当作“已禁用”）；`indeterminate`（超时 / 连接重置 / 握手前关闭 / 其它 TLS 错误）。SSLv2/SSLv3 固定 `not-probeable`（Node/OpenSSL 3.x 无法发起）。`tls12`/`tls13` 仅记录本次正常协商结果（另一个为 `unknown`）。
  - 修复缺陷：只支持 TLS 1.0/1.1 的服务（现代握手失败）不再被误判成 `tcp`/横幅，端口记 `protocol: 'https'`、`tlsOnly: 'legacy'` 并触发旧协议风险。
  - 计入连接预算（`ASSET_MAX_CHECKS` 与 dry-run `plannedChecks` 估算：443/8443/9443 等常见 TLS 端口 +2；执行时按「公网目标 > 可能的 TLS 端口 > 其它」顺序分配，预算不足标 `not-probeable` 并注明），新增导出 `classifyTlsProbeError`、`probeTlsVersions`。
- **本机监听面归属与漏扫覆盖**（显式开关：清单 `allowLocalSurface: true` 或资产 `localSurface: true`）：
  - 新增 `scripts/local-listeners.ps1`（Windows：`Get-NetTCPConnection -State Listen` + `Get-Process` + `(Get-Item $path).VersionInfo` + `Win32_Service` 映射 + `Win32_OperatingSystem`，PowerShell 把 JSON 写到临时文件、插件以 `stdio: 'ignore'` 等退出码后读取，规避受限沙箱下子进程 stdout EPERM；脚本带 UTF-8 BOM 兼容 PowerShell 5.1）与 `scripts/local-listeners.sh`（Linux `ss -H -ltnp`、macOS `lsof`）；Linux 无 `ss` 时用 `/proc/net/tcp*` inode → `/proc/<pid>/fd` 纯 Node 反查。任何采集失败只降级为 `localSurface.available=false` + `reason`，不中断扫描。
  - 旁路文件模式：`localListenersPath`（资产级/清单级，支持纯数组或 `{ os, listeners }`）读取本机导出的 JSON；权限/沙箱拦截时使用。Linux 采集无权限的端口进程名标 `unknown` 而不是留空。
  - 归一化：按端口保留绑定最宽的一条（`0.0.0.0`/`::` > 具体地址 > `127.*`/`::1`），输出 `localSurface = { requested, available, source: 'plugin'|'file'|'unavailable'|'none', reason, totals{listeners,all,loopback,specific}, gaps[] }`；开放端口条目可选带 `bind` / `processName` / `service` / `exePath`（仅 `includePaths: true`）/ `fileVersion` / `product` / `company`，且只合并到显式开启 `localSurface` 的目标。
  - 风险语义：回环（`127.0.0.1`）监听不再冒充暴露面（非高危服务与敏感端口降为 `info` 并写明「非网络暴露面」）；`bind=all` + 敏感端口在现有等级上一档（内网 `high`、公网 `critical`，detail 附进程/服务/路径）；新增 `category: 'coverage'` 的 `medium` 风险「监听面大于授权清单（实际 N 个 / 清单覆盖 M 个）」列出前 10 个未纳入清单的非回环监听（只提示，不自动扫描）。
  - 隐私：`exePath` 默认不写入 JSON 结果与文件报告，仅 `includePaths: true` 时带出；**永不进入 Webhook 载荷（推送前剥离）与历史快照**；新增 selftest Webhook 隐私断言。
- **指纹 → OSV 归属通道**：
  - 通道 1 多信源：`parseHttpHead` 新增捕获 `X-Runtime` / `X-Generator` / `X-AspNet-Version` / `X-AspNetMvc-Version` / `X-Jenkins`；`fingerprintSources` 按优先级汇总 本机二进制（`localSurface`）→ `httpServer` → 横幅 → `probeVersion` → `X-Runtime` → `X-Generator` → `X-AspNet` → 证书文本；支持同端口多个可核对产品（如 nginx + Rails + Express），命中来源回记到 `fingerprintChecks[].attributionSource`。映射表新增 Rails（`railties` / RubyGems）与 Express（`express` / npm，带版本时）。
  - 通道 2 `deepProbe`（默认 `false`）：复用 `detectExposedService` 结论，对 Redis（`INFO server`）、Memcached（`version`）、Docker Remote API（`GET /version`）、Elasticsearch（`GET /`）发一次标准只读版本查询，结果写入 `probeVersion` 并接入指纹/EOL；MongoDB 需二进制 wire protocol 不做探测并写入 warnings；实际请求记录在顶层 `deepProbes`，计入连接预算。
  - 通道 3 本机归属：新增导出 `parseLocalFingerprint`、`normalizeFileVersion`（逗号版本 `2017,09,25,3` → `2017.09.25.3`、去 `(WinBuild…)` 后缀）；本机开源组件（nginx/apache/mysqld/postgres/redis/dockerd/node/python 等）进入 EOL 通道，专有商业软件带版本进入 `no-intel-source`，无版本进入 `local-binary`，Windows 系统进程（svchost/services/lsass 等）归为 OS 组件由 OS EOL 覆盖。
  - `fingerprintUnmapped` 每条带原因分类 `[no-osv-ecosystem]` / `[version-not-exposed]` / `[no-intel-source]` / `[budget-exceeded]` / `[local-binary]`，摘要按分类计数；已识别版本的 Express 不再重复报「响应头不含版本」。
- **EOL 扩充与操作系统通道**：
  - `EOL_RULES` 从 6 扩到 30+ 产品（新增 Redis、MongoDB、Elasticsearch、Memcached、MySQL、MariaDB、PostgreSQL、RabbitMQ、Kafka、Traefik、HAProxy、Envoy、Consul、Vault、Jenkins、GitLab、Grafana、Prometheus、Node.js、Go、Ruby、.NET、Caddy、Rails、Django、Spring Boot、WordPress、Drupal、Joomla 等），全部 slug 经 endoflife.date 实测校验并导出 `VERIFIED_EOL_SLUGS` 白名单（selftest 断言防 404 slug）；`EOL_UNSUPPORTED_RULES` 补充 OpenSSH/OpenResty/IIS/Java/Exchange 及原因；`ASSET_MAX_EOL_CHECKS` 30 → 60。
  - 操作系统 EOL：Windows 按 build 在周期 `latest` 中反查（`10.0.19045 → 10-22h2`），再退回 `DisplayVersion`，都失败写 `eolUnknown` 不猜；Linux 支持 Ubuntu/Debian（版本号数字段归一匹配）。已 EOL 报 `high`（授权范围含公网/对外服务宿主机时 `critical`），detail 带 ESU 扩展支持日期；`eolChecks` 增加 `extendedSupport`、`os` 字段；新增 `eolUnknown[]` 列出识别到产品但版本拿不到/未匹配周期的条目。实测本机 Windows 10 22H2（10.0.19045）命中 `10-22h2`，EOL `2025-10-14`，ESU `2028-10-10`。
  - 导出 `matchEolCycle` 供语义回归测试（`1.18.0→1.18`、`1.1.1k→1.1.1` 行为不变）、导出 `EOL_RULES`、`matchOsEolCycle`、`normalizeOsInfo`、`summarizeLocalListeners`。
- 报告与卡片：Markdown/HTML 新增「本机监听面归属」章节（含未采集提示、totals、清单外监听表前 15）、端口表/卡片新增本机归属与 TLS 版本探测/只读版本查询信息、EOL 表新增扩展支持与 OS 行、未纳入 OSV 核对的原因分类说明、新增边界说明（TLS 三态、localSurface 隐私、OS EOL）。
- `asset_scan` 新增参数 `includePaths` / `legacyTlsProbe` / `deepProbe`；输出新增 `localSurface` / `eolUnknown` / `deepProbes`，端口条目新增可选 `tlsOnly` / `tlsProbe` / `probeVersion` / 本机归属字段，`fingerprintChecks` 新增 `attributionSource`，`eolChecks` 新增 `extendedSupport` / `os`（schema 同步）。
- 夹具：`examples/fixtures/local-listeners.json`（本机实测 77 条：全网卡 32 / 回环 43 / 指定地址 2；16900 `BarRemoteSrv` 2018,07,17,1）、`examples/fixtures/legacy-tls/` 自签测试证书（仅用于本地 selftest TLS 服务器）。
- 自检扩到 34 项（新增 [31] TLS 旧协议三态探测、[32] 本机监听面归属与 OS EOL（含降级路径、includePaths、Webhook 不含 exePath）、[33] 指纹归属多信源与 deepProbe、[34] EOL 白名单与 OS 周期匹配）。

## v0.14.0

- **lockfile 生态扩展（零依赖、内置窄解析器，不执行任何外部包管理器命令）**：
  - 新增 `pnpm-lock.yaml` / `pnpm-lock.yml`（lockfileVersion 6.x / 9.x）：只解析 `packages:` + `importers:`（`snapshots:` 键与 packages 重复，跳过避免重复计数）；剥离 `(peer@x)` 后缀并去重；`importers` 三个依赖组都记为直接依赖；`link:` / `file:` / `workspace:` 记入 `localDeps`，tarball / git URL 落 `skipped`（标注非 registry）。
  - 新增 `yarn.lock`（Yarn Classic v1 与 Berry v2+）：解析多行描述符与 `version "…"` / `version: …`；`workspace:` / `link:` / `file:` 本地包单列；git / tarball 等非 registry 来源落 `skipped`；两种格式均无根依赖清单，`meta.direct = null`、显示「含传递依赖」，不伪造直接依赖数量。
  - 新增 `Cargo.lock`：按 `crates.io` 生态查询，同名多版本都保留；`git+` 落 `skipped`，无 `source` 的本地/工作区包记入 `localDeps`；`meta.direct = null`。
  - 新增 `go.mod`：只解析 `require` 块与单行 `require`，忽略 `replace` / `exclude` / `retract`；`// indirect` 标记传递依赖；版本保留 `v` 前缀按 `Go` 生态查询。
  - 启用清单 `detectManifestKind` 并抽出 `isLockKind()`，扫描分发、直接/传递统计、上限、报告文案与 `vuln_fix` 拒绝分支统一走 lockfile 判定；仍不支持 `pom.xml`、`go.sum`、`composer.lock`、`Gemfile.lock`。
- **版本表达语义修正（`package.json`）**：`>=1.2.3`、`>1.2.3`、`>=1.2.3 <2.0.0` 等范围声明抽出下界版本查询并标注（`meta.rangeDeps`、摘要、报告「范围声明（按下界版本查询）」）；`*` / `latest` / `x` / 空声明跳过并在摘要提示「范围声明无法定位实际版本，请扫描同目录 lockfile」；`workspace:` / `link:` / `file:` / `portal:` / `catalog:` 记入 `meta.localDeps`（不再污染 `skipped`）；`git+…` / tarball / `github:` / `npm:` 别名落 `skipped` 并标注「非 registry 版本，不在 OSV 坐标覆盖内」；扫描 `package.json` 时若同目录存在 `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`，通过 `meta.suggestion` 与摘要提示改扫。
- **扫描上限与去重**：`MAX_LOCK_DEPS` 600 → 1500；截断前先排序（直接依赖优先，其余按包名/版本），提示「已优先保留直接依赖」；`uniqueDeps` 对 `Go` / `crates.io` / `Maven` 保留大小写，npm / PyPI 不区分。新增导出 `truncateDeps(deps, limit)` 供测试与复用。
- **lockfile 命中项只读增强**（`vuln_scan_manifest` / `vuln_report`）：来自 lockfile 的 `vulnerable` 条目新增 `parents`（从 pnpm `snapshots`、npm `packages[*].dependencies` / v1 嵌套树、yarn 依赖块反查引入方；无父信息返回空数组）、`commands`（对应包管理器只读命令：`pnpm update` + `pnpm why`、`npm install` + `npm audit fix`、`yarn up` + `yarn why`、`cargo update -p` + `cargo tree -i`、`go get` + `go mod why`）与 `overrideTemplate`（`overrides` / `pnpm.overrides` / `resolutions` JSON 片段，只作为字符串返回，绝不写入文件）。`vuln_scan_manifest` 输出新增 `meta` 字段并在 schema 中声明。
- `vuln_fix` 边界：对 `npm-lock` / `pnpm-lock` / `yarn-lock` / `cargo-lock` / `go-mod` 一律抛出「不能直接修改 lockfile」并给出对应包管理器命令，磁盘文件 mtime 不变；改写分支改为显式白名单（仅 `npm-package` / `requirements-txt`）。`vuln_scan_manifest` / `vuln_report` / `vuln_fix` 的描述同步新格式与只读增强。
- CLI：目录自动选择顺序改为 `package-lock.json` → `pnpm-lock.yaml` → `yarn.lock` → `npm-shrinkwrap.json` → `package.json` → `Cargo.lock` → `go.mod` → `requirements.txt`；`scan --format json` 新增 `meta`；帮助文案与 `selftest` 项数同步。
- 新增夹具 `examples/fixtures/`：`pnpm-v9`、`pnpm-v6`、`yarn-v1`、`yarn-berry`、`cargo`、`go`。
- 自检扩到 30 项（新增 [26] pnpm v9/v6、[27] yarn v1/berry、[28] Cargo.lock 与 go.mod、[29] lockfile 只读增强与 `vuln_fix` 拒绝边界、[30] 截断排序与大小写去重；改写 [14] 为版本表达语义与同目录 lockfile 提示）。

## v0.13.0

- **范围缺口闭环（不再静默跳过公网目标）**：
  - 未授权的公网目标（资产 IP 或域名解析到的公网地址）不再导致整份授权清单报错，也不再被静默跳过，而是列入 `scopeGaps[{ name, target, address, reason: 'public-not-authorized', level: 'high', title, detail }]`，同时作为 `category: 'scope'` 的高风险项进入 `risks`，并出现在正文、Markdown 报告、HTML 卡片红色告警条、趋势看板顶部、Webhook 触发原因与通用 JSON、`asset_inventory` 台账（行状态为“未扫描（公网未授权）”）。
  - 授权支持**资产级放行**：资产条目加 `"allowPublic": true`（或沿用 `allowPublicTargets: true`）后才会实际扫描该公网目标；结果项新增 `isPublic` 字段。
  - 新增风险级别 **`critical`（紧急）**：已放行的公网目标上，确认暴露服务、旧 TLS 协议由 high 升为 critical，弱套件由 medium 升为 high，未确认敏感端口由 info 升为 medium，标题追加“（公网）”。
  - 服务识别新增 VNC（任意端口识别 `RFB xxx.xxx` 横幅），敏感端口新增 23 Telnet、445 SMB、5901 VNC。
- **趋势看板与历史兼容**：
  - 新增工具 `asset_dashboard(path, output?)`（共 7 个工具）与 CLI `vuln-hunter dashboard`：读取历史快照生成单文件离线 HTML 趋势看板（开放端口趋势、风险等级堆叠趋势、最近变化、快照时间线、端口生命周期、范围缺口告警），内联 SVG、无外部资源、支持深色模式与打印。
  - 快照新增 `summary`（各等级风险数、开放端口、EOL、范围缺口、新增/关闭/变化数、目标数、执行检查数、是否部分执行）与 `scopeGaps`；v0.12 及更早的快照自动兼容并在看板上标注“早期快照”。
  - 单次 `asset_scan` 的 HTML 卡片与 Markdown 报告新增“巡检趋势”段落（最近 12 次快照迷你图）；本次没有可扫描目标时不再写入空快照。
  - 新增 CLI `vuln-hunter scope <授权清单>`：扫描前先看清目标分类（内网 / 回环 / 域名 / 公网已授权）、计划连接数与范围缺口。
- **常驻巡检与系统定时任务**：`scripts/asset-watch.mjs` 新增 `--watch`、`--every <N><s|m|h|d>`、`--max-runs`、`--dashboard`、`--dashboard-output`、`--install-task`、`--uninstall-task`、`--task-status`、`--print-task`、`--task-name`、`--task-time HH:MM`、`--no-dashboard`；Windows 用 `schtasks`、Linux 用 `crontab`、macOS 用 `LaunchAgent`；每轮重新读取授权清单并可选刷新趋势看板；Webhook 触发原因新增范围缺口与紧急项。
- 自检扩到 25 项（新增 [23] 范围缺口闭环与公网风险上调、[24] 趋势看板与旧快照兼容、[25] 常驻巡检与定时任务预览）。

## v0.12.0

- `asset_scan` 与 `scripts/asset-watch.mjs` 新增 **Webhook 通知**：
  - 自动按域名识别企业微信（`qyapi.weixin.qq.com`）、钉钉（`oapi.dingtalk.com`）、飞书（`open.feishu.cn` / `open.larksuite.com`）机器人，其他地址发送通用 JSON；内网/自建机器人可用 `webhookType` 显式指定格式。
  - 默认仅在有新增开放端口、指纹/状态变化、TLS 证书 30 天内到期或已过期、EOL 或即将 EOL、高风险项时推送；`webhookAlways=true` 时每次扫描都推送（巡检日报）。
  - 钉钉与飞书支持“加签”（`webhookSecret` / `--webhook-secret` / `VULN_HUNTER_WEBHOOK_SECRET`），企业微信不支持加签；Webhook 地址也可用 `VULN_HUNTER_WEBHOOK_URL` 环境变量提供。
  - `asset_scan` 返回新增字段 `notification = { attempted, sent, type, reasons, error }`；dry-run 只校验参数、不发送；推送失败不影响扫描结果与退出码。
- 仓库级安全流水线 `.github/workflows/security.yml`：`dependency-gate`（vuln-hunter 门禁 + SARIF）与 `code-scan`（Semgrep SAST、Gitleaks 密钥扫描、Trivy 文件系统扫描，各自上传 SARIF 到 Code Scanning）；Action 全部固定到 40 位提交 SHA。
- 新增 `.github/dependabot.yml`：每周自动检查 `github-actions` 与 `npm` 依赖并提升级 PR（7 天冷却期、分组更新）。
- `ci.yml` 的 Action 同步固定到提交 SHA 并升级到 checkout v7 / setup-node v7。
- 自检扩到 22 项（新增 [22] Webhook 通知：通用 JSON、企业微信、钉钉加签、飞书卡片、dry-run 不推送与失败降级）。

## v0.11.0

- 新增**独立命令行入口** `bin/vuln-hunter.mjs`（`package.json` 的 `bin` 名称为 `vuln-hunter`，零 npm 依赖，Node.js 18+）：`scan`、`report`、`lookup`、`fix`、`inventory`、`selftest`、`version`、`help`。
- `scan` 支持 `--format text|json|md|sarif`、`--output`、`--fail-on kev|critical|high|medium|low|any`（CI 门禁）、`--ignore` / `--no-ignore`；清单参数可以是目录（自动选择 `package-lock.json` / `npm-shrinkwrap.json` / `package.json` / `requirements.txt`）。
- 新增 **SARIF 2.1.0** 输出：每条漏洞带规则、等级（KEV/高危为 error）、仓库相对路径、稳定指纹与修复版本，可上传 GitHub Code Scanning。
- 新增**忽略清单** `.vuln-hunter-ignore.json`（编号/CVE/别名、原因、到期日；过期自动恢复告警）。
- 退出码约定：`0` 成功 / 门禁通过，`1` 执行失败或参数错误，`2` 门禁未通过。
- 工程化：`package.json` 增加 `bin`、`scripts`（`npm test`）、`engines`；新增 `.gitattributes`（LF 统一换行）；CI 升级为 `.github/workflows/ci.yml`（21 项自检 + CLI 冒烟 + SARIF 与门禁断言）；`index.js` 额外导出 `runScan` 与 `buildMarkdown` 供 CLI 复用（不改变 dsh 工具行为）。
- 自检扩到 21 项（新增 [21] 独立 CLI 与 CI 门禁）。

## v0.10.0

- `asset_scan` 新增**配置与暴露面风险识别**（`risks`）：TLS 协商协议/弱套件、证书过期与到期提醒/自签、缺失安全响应头（CSP、HSTS、X-Frame-Options 等）、疑似高危服务暴露（Redis/MongoDB/Docker Remote API/Elasticsearch/Memcached 仅凭横幅与响应头识别）、敏感端口提示。
- `asset_scan` 新增 **endoflife.date 生命周期（EOL）核对**（`eolChecks` / `eolUnsupported`）：nginx、Apache、PHP、OpenSSL、Docker Engine、Tomcat，支持同端口多产品分别核对，周期数据缓存 24 小时，失败自动降级。
- 报告与 HTML 巡检卡片展示风险与 EOL 段落；端口表新增 TLS 协议/套件与缺失安全响应头列；`output` 后缀在发包前校验。
- 自检扩到 20 项。

## v0.9.0

- 服务指纹 OSV 映射从 6 类扩到 16 类（新增 Tornado、aiohttp、Uvicorn、Daphne、mod_wsgi、Meinheld、Undertow、WEBrick、Phusion Passenger、Cowboy）；无版本响应头产品也标注为未覆盖。
- `asset_scan` 的 `output` 支持 `.html`：单文件离线 HTML 巡检卡片（深色模式、打印友好、无外部资源）。
- 自检扩到 19 项。

## v0.8.0

- `asset_scan` 每次实际扫描保存历史快照（保留 30 份）并与上次对比，输出新增/关闭端口与指纹变化。
- 服务指纹映射 OSV 核对已知漏洞。
- 新增 `asset_inventory` 导出资产清单（CSV/JSON/Markdown）。
- 新增命令行定时巡检 `scripts/asset-watch.mjs`。

## v0.7.0

- 新增 `asset_scan` 授权资产扫描（非侵入式）：授权清单校验、`confirm` 与授权编号一致才发包、范围与连接上限、TCP/TLS/HTTP HEAD/横幅识别。

## v0.6.0

- `vuln_scan_manifest` 支持 `package-lock.json` / `npm-shrinkwrap.json`（v1/v2/v3，覆盖传递依赖）。

## v0.5.0

- 新增 `vuln_fix`：dry-run 修复计划、OSV 复查验证目标版本、备份后改写清单、可选 `npm install` 并复扫。

## v0.4.0

- 新增 `vuln_report`：生成 Markdown 漏洞报告。

## v0.3.0

- 接入 EPSS 利用概率与 CISA KEV 已利用目录，按 KEV > 严重度 > EPSS 排序。

## v0.2.0

- 新增 `vuln_scan_manifest`：批量扫描依赖清单（`package.json`、`requirements*.txt`）。

## v0.1.0

- 新增 `vuln_lookup`：基于 OSV 的单组件漏洞查询。
