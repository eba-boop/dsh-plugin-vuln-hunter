# 更新日志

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
