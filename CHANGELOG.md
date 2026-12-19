# 更新日志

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
