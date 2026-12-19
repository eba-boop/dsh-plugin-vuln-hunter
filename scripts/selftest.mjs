/**
 * 本地自检：不依赖 dsh 宿主，直接调用插件注册的工具验证核心逻辑。
 * 运行：node scripts/selftest.mjs
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, unlink, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { apply, collectPortRisks } from '../index.js'

const fixture = (name) => fileURLToPath(new URL(`../examples/vulnerable-app/${name}`, import.meta.url))

const registered = []
const toolsService = {
  register(tool) {
    registered.push(tool)
    return () => {}
  },
}
const fakeCtx = {
  tools: toolsService,
  get(service) {
    return service === 'tools' ? toolsService : undefined
  },
}

apply(fakeCtx)
assert.equal(registered.length, 7, '插件应该注册 7 个工具')
assert.deepEqual(
  registered.map((item) => item.name).sort(),
  ['asset_dashboard', 'asset_inventory', 'asset_scan', 'vuln_fix', 'vuln_lookup', 'vuln_report', 'vuln_scan_manifest'],
)
console.log('[1] 注册成功：', registered.map((item) => item.name).join(', '))

const tool = registered.find((item) => item.name === 'vuln_lookup')
const scanTool = registered.find((item) => item.name === 'vuln_scan_manifest')
const reportTool = registered.find((item) => item.name === 'vuln_report')
const fixTool = registered.find((item) => item.name === 'vuln_fix')
const assetTool = registered.find((item) => item.name === 'asset_scan')
const inventoryTool = registered.find((item) => item.name === 'asset_inventory')
const dashboardTool = registered.find((item) => item.name === 'asset_dashboard')

const VULN_KEYS = [
  'aliases',
  'cves',
  'epss',
  'epssPercentile',
  'fixed',
  'id',
  'inKev',
  'score',
  'severity',
  'summary',
]

function assertVulnShape(vuln) {
  assert.deepEqual(Object.keys(vuln).sort(), VULN_KEYS)
  assert.equal(typeof vuln.id, 'string')
  assert.equal(typeof vuln.summary, 'string')
  assert.ok(Array.isArray(vuln.aliases))
  assert.ok(Array.isArray(vuln.cves))
  assert.equal(typeof vuln.severity, 'string')
  assert.ok(['CRITICAL', 'HIGH', 'MODERATE', 'LOW', 'UNKNOWN'].includes(vuln.severity))
  assert.equal(typeof vuln.score, 'string')
  assert.equal(typeof vuln.epss, 'string')
  assert.equal(typeof vuln.epssPercentile, 'string')
  assert.equal(typeof vuln.inKev, 'boolean')
  assert.ok(Array.isArray(vuln.fixed))
}

// 校验返回结构与 output.schema 完全一致（schema 声明了 additionalProperties: false）
function assertMatchesOutputSchema(value) {
  assert.deepEqual(Object.keys(value).sort(), ['count', 'query', 'text', 'vulns'])
  assert.equal(typeof value.text, 'string')
  assert.equal(typeof value.query, 'string')
  assert.equal(typeof value.count, 'number')
  assert.ok(Array.isArray(value.vulns))
  assert.equal(value.count, value.vulns.length)
  for (const vuln of value.vulns) assertVulnShape(vuln)
}

function assertMatchesScanSchema(value) {
  assert.deepEqual(
    Object.keys(value).sort(),
    ['failed', 'kind', 'manifest', 'scanned', 'skipped', 'text', 'vulnerable'],
  )
  assert.equal(typeof value.text, 'string')
  assert.equal(typeof value.manifest, 'string')
  assert.equal(typeof value.kind, 'string')
  assert.equal(typeof value.scanned, 'number')
  assert.ok(Array.isArray(value.skipped))
  assert.ok(Array.isArray(value.failed))
  assert.ok(Array.isArray(value.vulnerable))
  for (const item of value.vulnerable) {
    assert.deepEqual(Object.keys(item).sort(), ['ecosystem', 'package', 'severity', 'version', 'vulns'])
    for (const vuln of item.vulns) assertVulnShape(vuln)
  }
}

const value = await tool.execute({ ecosystem: 'npm', package: 'lodash', version: '4.17.20' })
assertMatchesOutputSchema(value)
assert.ok(value.count > 0, 'lodash@4.17.20 应该命中已知漏洞')
assert.ok(value.vulns.some((vuln) => vuln.cves.length > 0), '应从 aliases 提取 CVE 编号')
assert.ok(value.vulns.some((vuln) => vuln.epss !== ''), '应能取到 EPSS 分数')
console.log('[2] 真实查询通过：', value.text)

const content = tool.output.render({}, value)
assert.equal(content[0].type, 'text')
assert.equal(content[0].text, value.text)
const meta = tool.output.presentationMeta({}, value)
assert.equal(meta.kind, 'vuln-lookup')
assert.equal(meta.count, value.count)
console.log('[3] render / presentationMeta 通过')

const empty = await tool.execute({ ecosystem: 'npm', package: 'is-number', version: '7.0.0' })
assertMatchesOutputSchema(empty)
console.log('[4] 空结果场景通过：', empty.text)

await assert.rejects(
  () => tool.execute({ ecosystem: 'npm', package: 'lodash', version: '' }),
  /需要 ecosystem、package、version/,
)
console.log('[5] 缺少参数时正确抛错')

const scan = await scanTool.execute({ path: fixture('package.json') })
assertMatchesScanSchema(scan)
const names = scan.vulnerable.map((item) => item.package)
assert.ok(names.includes('lodash'), '批量扫描应命中 lodash')
assert.ok(names.includes('minimist'), '批量扫描应命中 minimist')
assert.ok(names.includes('jquery'), '批量扫描应命中 jquery')
assert.ok(!names.includes('left-pad'), 'left-pad@1.3.0 不应出现在漏洞列表')
assert.equal(scan.scanned, 7, '应解析 7 个精确版本依赖')
const jquery = scan.vulnerable.find((item) => item.package === 'jquery')
assert.ok(jquery.vulns.some((vuln) => vuln.inKev), 'jquery@3.4.1 应命中 CISA KEV（CVE-2020-11023）')
assert.equal(scan.vulnerable[0].package, 'jquery', '含 KEV 漏洞的依赖应排在最前')
const scanMeta = scanTool.output.presentationMeta({}, scan)
assert.equal(scanMeta.kind, 'vuln-scan')
assert.equal(scanMeta.vulnerable.length, scan.vulnerable.length)
assert.ok(scanMeta.vulnerable[0].kevCount >= 1, 'presentationMeta 应带 kevCount')
console.log('[6] 批量扫描 package.json 通过：', scan.text)

const pyScan = await scanTool.execute({ path: fixture('requirements.txt') })
assertMatchesScanSchema(pyScan)
assert.ok(pyScan.vulnerable.some((item) => item.package === 'requests'), 'requests@2.19.0 应命中')
assert.ok(pyScan.skipped.some((item) => item.startsWith('Django')), '带范围约束的行应被跳过')
console.log('[7] 批量扫描 requirements.txt 通过：', pyScan.text)

await assert.rejects(() => scanTool.execute({ path: '' }), /需要 path 参数/)
await assert.rejects(() => scanTool.execute({ path: fixture('package.json').replace('package.json', 'go.mod') }), /暂不支持/)
await assert.rejects(() => scanTool.execute({ path: fixture('not-exist.json').replace('not-exist.json', 'requirements-missing.txt') }), /读取清单文件失败/)
console.log('[8] 异常输入处理通过')

const reportPath = join(tmpdir(), `vuln-report-selftest-${Date.now()}.md`)
const report = await reportTool.execute({ path: fixture('package.json'), output: reportPath })
assert.deepEqual(
  Object.keys(report).sort(),
  ['failedCount', 'kevCount', 'manifest', 'reportPath', 'scanned', 'skippedCount', 'text', 'vulnCount', 'vulnerableCount'],
)
assert.equal(report.reportPath, reportPath)
assert.equal(report.scanned, 7)
assert.equal(report.vulnerableCount, 5)
assert.equal(report.vulnCount, scan.vulnerable.reduce((sum, item) => sum + item.vulns.length, 0))
assert.ok(report.kevCount >= 1, '报告应统计 KEV 漏洞数')
const markdown = await readFile(reportPath, 'utf8')
assert.ok(markdown.startsWith('# 依赖漏洞扫描报告'), '报告应有标题')
assert.ok(markdown.includes('## 修复顺序总览'))
assert.ok(markdown.includes('| 1 | `jquery@3.4.1`'), 'jquery 应排在修复顺序第一位')
assert.ok(markdown.includes('## 漏洞明细'))
assert.ok(markdown.includes('CVE-2020-11023'), '应包含 KEV 对应的 CVE 编号')
assert.ok(markdown.includes('## 未发现已知漏洞的依赖'))
assert.ok(markdown.includes('`left-pad@1.3.0`'))
assert.ok(markdown.includes('## 说明与边界'))
const reportMeta = reportTool.output.presentationMeta({}, report)
assert.equal(reportMeta.kind, 'vuln-report')
assert.equal(reportMeta.reportPath, reportPath)
console.log('[9] Markdown 报告生成通过：', report.text)
await unlink(reportPath)
await assert.rejects(() => reportTool.execute({ path: fixture('package.json'), output: join(tmpdir(), 'x.txt') }), /需要以 \.md 结尾/)
console.log('[10] 报告输出路径校验通过')

const FIX_KEYS = [
  'afterVulnCount',
  'afterVulnerable',
  'applied',
  'backupPath',
  'beforeVulnCount',
  'beforeVulnerable',
  'commands',
  'installNote',
  'installOk',
  'installRan',
  'kind',
  'manifest',
  'manual',
  'mode',
  'plan',
  'rechecked',
  'remaining',
  'text',
]

const fixDir = join(tmpdir(), `vuln-fix-selftest-${Date.now()}`)
await mkdir(fixDir, { recursive: true })
const fixManifest = join(fixDir, 'package.json')
await copyFile(fixture('package.json'), fixManifest)
const originalRaw = await readFile(fixManifest, 'utf8')

const dry = await fixTool.execute({ path: fixManifest })
assert.deepEqual(Object.keys(dry).sort(), FIX_KEYS)
assert.equal(dry.mode, 'dry-run')
assert.equal(dry.applied, false)
assert.equal(await readFile(fixManifest, 'utf8'), originalRaw, 'dry-run 不能修改文件')
assert.ok(dry.plan.some((item) => item.package === 'jquery' && item.target === '3.5.0' && !item.breaking))
assert.ok(dry.plan.some((item) => item.package === 'minimist' && item.target === '1.2.6' && !item.breaking))
assert.ok(dry.plan.some((item) => item.package === 'lodash' && item.target === '4.18.1'))
assert.ok(dry.plan.some((item) => item.package === 'axios' && item.breaking && item.fixable))
assert.ok(dry.plan.every((item) => item.fixable && item.verified), 'dry-run 目标版本都应经过 OSV 复查确认可清零')
assert.equal(dry.commands.length, 2)
await assert.rejects(() => fixTool.execute({ path: fixManifest, install: true }), /必须与 apply=true/)
console.log('[11] vuln_fix dry-run 通过：', dry.text)

const applied = await fixTool.execute({ path: fixManifest, apply: true })
assert.deepEqual(Object.keys(applied).sort(), FIX_KEYS)
assert.equal(applied.mode, 'applied')
assert.equal(applied.applied, true)
assert.equal(applied.installRan, false)
assert.ok(applied.backupPath.length > 0)
assert.equal(await readFile(applied.backupPath, 'utf8'), originalRaw, '备份应为原始内容')
const patched = JSON.parse(await readFile(fixManifest, 'utf8'))
assert.equal(patched.dependencies.jquery, '3.5.0')
assert.equal(patched.dependencies.minimist, '^1.2.6')
assert.equal(patched.devDependencies.mocha, '8.0.0')
assert.equal(applied.rechecked, true)
assert.equal(applied.afterVulnerable, 0)
assert.equal(applied.afterVulnCount, 0)
assert.deepEqual(applied.remaining, [])
console.log('[12] vuln_fix apply 通过：', applied.text)
await rm(fixDir, { recursive: true, force: true })

await assert.rejects(
  () => fixTool.execute({ path: fixture('package.json').replace('package.json', 'package-lock.json') }),
  /不能直接修改 lockfile/,
)
await assert.rejects(() => fixTool.execute({ path: '' }), /需要 path 参数/)
console.log('[13] vuln_fix 边界校验通过')

// [14] 范围版本写法：应跳过而不是误报；报告里应出现“跳过的条目”
const rangeDir = join(tmpdir(), `vuln-range-selftest-${Date.now()}`)
await mkdir(rangeDir, { recursive: true })
const rangeManifest = join(rangeDir, 'package.json')
await writeFile(
  rangeManifest,
  JSON.stringify(
    {
      name: 'range-fixture',
      version: '1.0.0',
      private: true,
      dependencies: { lodash: '4.17.20', 'some-range': '>=1.0.0 <2.0.0' },
    },
    null,
    2,
  ),
  'utf8',
)
const rangeScan = await scanTool.execute({ path: rangeManifest })
assertMatchesScanSchema(rangeScan)
assert.equal(rangeScan.scanned, 1, '仅 lodash 可确定精确版本')
assert.ok(rangeScan.skipped.some((item) => item.startsWith('some-range')), '范围版本应被跳过')
assert.ok(!rangeScan.vulnerable.some((item) => item.package === 'some-range'))
const rangeReportPath = join(rangeDir, 'report.md')
await reportTool.execute({ path: rangeManifest, output: rangeReportPath })
assert.ok((await readFile(rangeReportPath, 'utf8')).includes('## 跳过的条目'), '报告应列出跳过条目')
await rm(rangeDir, { recursive: true, force: true })
console.log('[14] 范围版本跳过与报告跳过段通过')

// [15] lockfile 扫描：覆盖传递依赖，反映实际安装版本
const lockScan = await scanTool.execute({ path: fixture('package-lock.json') })
assertMatchesScanSchema(lockScan)
assert.equal(lockScan.kind, 'npm-lock')
assert.ok(lockScan.scanned > 200, 'lockfile 应解析出全部安装依赖（含传递依赖）')
assert.ok(lockScan.vulnerable.length > scan.vulnerable.length, 'lockfile 应发现比清单更多的漏洞依赖')
assert.ok(lockScan.vulnerable.some((item) => item.package === 'qs'), 'express 的传递依赖 qs 应被扫出')
assert.ok(lockScan.vulnerable.some((item) => item.package === 'serialize-javascript'), 'mocha 的传递依赖应被扫出')
assert.ok(!lockScan.vulnerable.some((item) => item.package === 'minimist'), 'lockfile 中 minimist 已解析为 1.2.8，不应命中')
assert.ok(lockScan.text.includes('lockfile v3'), '摘要应标注 lockfile 版本')
assert.ok(lockScan.text.includes('传递'), '摘要应标注传递依赖数量')
const lockJquery = lockScan.vulnerable.find((item) => item.package === 'jquery')
assert.ok(lockJquery.vulns.some((vuln) => vuln.inKev), '批量查询后 jquery 仍应识别 KEV 漏洞')
assert.equal(lockScan.vulnerable[0].package, 'jquery', 'lockfile 扫描首位仍应是含 KEV 的 jquery')
assert.equal(scanTool.output.presentationMeta({}, lockScan).kind, 'vuln-scan')
console.log('[15] lockfile 扫描通过：', lockScan.text.slice(0, 90) + '…')

// [16] 授权资产扫描：预检、授权校验与拒绝越界
const ASSET_KEYS = [
  'authorizationRef',
  'authorizedBy',
  'diff',
  'eolChecks',
  'eolUnsupported',
  'executedChecks',
  'fingerprintChecks',
  'fingerprintUnmapped',
  'finishedAt',
  'historyPath',
  'mode',
  'notification',
  'openPorts',
  'outputPath',
  'plannedChecks',
  'plannedHosts',
  'results',
  'risks',
  'scope',
  'scopeGaps',
  'skipped',
  'startedAt',
  'text',
  'validFrom',
  'validUntil',
  'warnings',
]
const INVENTORY_KEYS = [
  'authorizationRef',
  'authorizedBy',
  'expired',
  'format',
  'lastScanAt',
  'openPorts',
  'outputPath',
  'rowCount',
  'rows',
  'scanned',
  'scope',
  'text',
  'validFrom',
  'validUntil',
  'warnings',
]
const assetDir = join(tmpdir(), `vuln-asset-selftest-${Date.now()}`)
await mkdir(assetDir, { recursive: true })
const assetHits = []
const assetServer = http.createServer((req, res) => {
  assetHits.push(`${req.method} ${req.url}`)
  res.writeHead(200, { Server: 'Jetty(10.0.18)', 'X-Powered-By': 'selftest' })
  res.end('ok')
})
await new Promise((resolvePromise) => assetServer.listen(0, '127.0.0.1', resolvePromise))
const assetOpenPort = assetServer.address().port
const closedProbe = net.createServer()
await new Promise((resolvePromise) => closedProbe.listen(0, '127.0.0.1', resolvePromise))
const assetClosedPort = closedProbe.address().port
await new Promise((resolvePromise) => closedProbe.close(resolvePromise))
const assetScopeBase = {
  scope: '自检用授权范围',
  authorizedBy: '自检脚本',
  authorizationRef: 'SELFTEST-REF-001',
  validFrom: '2026-01-01',
  validUntil: '2027-12-31',
  allowPublicTargets: false,
}
const writeAssetScope = async (name, patch) => {
  const file = join(assetDir, name)
  await writeFile(file, JSON.stringify({ ...assetScopeBase, ...patch }), 'utf8')
  return file
}
const assetScope = await writeAssetScope('scope.json', {
  assets: [{ target: '127.0.0.1', name: '本地自测', ports: [assetOpenPort, assetClosedPort] }],
})
const assetDry = await assetTool.execute({ path: assetScope })
assert.deepEqual(Object.keys(assetDry).sort(), ASSET_KEYS)
assert.equal(assetDry.mode, 'dry-run')
assert.equal(assetDry.plannedHosts, 1)
assert.equal(assetDry.plannedChecks, 2)
assert.equal(assetDry.executedChecks, 0)
assert.deepEqual(assetDry.results, [])
assert.equal(assetHits.length, 0, 'dry-run 不能发起任何网络请求')
await assert.rejects(() => assetTool.execute({ path: assetScope, confirm: 'WRONG-REF' }), /授权确认不匹配/)
assert.equal(assetHits.length, 0, '确认不匹配时不能发包')
await assert.rejects(
  () => assetTool.execute({ path: assetScope, output: join(assetDir, 'x.md') }),
  /仅在确认并实际扫描时写入/,
)
const expiredScope = await writeAssetScope('expired.json', {
  validFrom: '2025-01-01',
  validUntil: '2025-12-31',
  assets: [{ target: '127.0.0.1', ports: [80] }],
})
await assert.rejects(() => assetTool.execute({ path: expiredScope }), /不在授权有效期/)
const publicScope = await writeAssetScope('public.json', { assets: [{ target: '8.8.8.8', ports: [53] }] })
const publicDry = await assetTool.execute({ path: publicScope })
assert.equal(publicDry.mode, 'dry-run')
assert.equal(publicDry.plannedHosts, 0, '未授权的公网目标不应计入可扫描目标')
assert.equal(publicDry.scopeGaps.length, 1, '未授权的公网目标应列入范围缺口')
assert.equal(publicDry.scopeGaps[0].address, '8.8.8.8')
assert.equal(publicDry.scopeGaps[0].reason, 'public-not-authorized')
assert.equal(publicDry.scopeGaps[0].level, 'high')
assert.ok(publicDry.text.includes('范围缺口'), 'dry-run 正文必须显式提示范围缺口')
assert.ok(publicDry.text.includes('allowPublic'), 'dry-run 应给出关闭缺口的操作方式')
const publicAllowedScope = await writeAssetScope('public-allowed.json', {
  assets: [{ target: '8.8.8.8', name: '已授权公网目标', ports: [53], allowPublic: true }],
})
const publicAllowedDry = await assetTool.execute({ path: publicAllowedScope })
assert.equal(publicAllowedDry.mode, 'dry-run')
assert.equal(publicAllowedDry.plannedHosts, 1, '资产级 allowPublic=true 应放行公网目标')
assert.equal(publicAllowedDry.scopeGaps.length, 0)
assert.ok(publicAllowedDry.warnings.some((item) => item.includes('公网')), '放行公网目标必须有醒目提示')
assert.equal(assetHits.length, 0, '公网目标 dry-run 不能发包')
const metadataScope = await writeAssetScope('metadata.json', {
  assets: [{ target: '169.254.169.254', ports: [80] }],
})
await assert.rejects(() => assetTool.execute({ path: metadataScope }), /禁止扫描/)
const hugeScope = await writeAssetScope('huge.json', { assets: [{ target: '10.0.0.0/16', ports: [80] }] })
await assert.rejects(() => assetTool.execute({ path: hugeScope }), /目标数量超限/)
await assert.rejects(() => assetTool.execute({ path: join(assetDir, 'missing.json') }), /读取授权范围文件失败/)
console.log('[16] 授权资产扫描预检与越界校验通过')

// [17] 授权资产扫描真实执行（仅本机回环 + 自建 HTTP 服务）
const assetReportPath = join(assetDir, 'asset-report.md')
const assetScan = await assetTool.execute({ path: assetScope, confirm: 'SELFTEST-REF-001', output: assetReportPath })
assert.deepEqual(Object.keys(assetScan).sort(), ASSET_KEYS)
assert.equal(assetScan.mode, 'scanned')
assert.equal(assetScan.executedChecks, 2)
assert.equal(assetScan.openPorts, 1)
assert.equal(assetScan.results.length, 1)
const local = assetScan.results[0]
assert.deepEqual(Object.keys(local).sort(), ['address', 'checkedPorts', 'isPublic', 'name', 'ports', 'target'])
assert.equal(local.address, '127.0.0.1')
assert.equal(local.isPublic, false)
assert.equal(local.checkedPorts, 2)
assert.equal(local.ports.length, 1, '只应报告开放端口')
const openEntry = local.ports[0]
assert.deepEqual(Object.keys(openEntry).sort(), [
  'banner',
  'httpServer',
  'httpStatus',
  'missingSecurityHeaders',
  'port',
  'protocol',
  'tlsCipher',
  'tlsDaysLeft',
  'tlsIssuer',
  'tlsProtocol',
  'tlsSubject',
  'tlsValidTo',
])
assert.equal(openEntry.port, assetOpenPort)
assert.equal(openEntry.protocol, 'http')
assert.equal(openEntry.httpStatus, 200)
assert.ok(openEntry.httpServer.includes('Jetty(10.0.18)'), '应识别 Server 响应头')
assert.ok(assetHits.length > 0 && assetHits.every((hit) => hit.startsWith('HEAD /')), '只发送 HEAD / 请求')
assert.equal(assetScan.outputPath, assetReportPath)
assert.equal(assetScan.diff.baseline, true, '首次扫描应建立基线快照')
assert.equal(assetScan.diff.added.length, 0)
assert.ok(assetScan.historyPath.includes('.vuln-hunter-history'), '应写入历史快照')
assert.equal(assetScan.fingerprintChecks.length, 1, '应识别 Jetty 指纹并核对 1 次')
const jettyCheck = assetScan.fingerprintChecks[0]
assert.equal(jettyCheck.product, 'Eclipse Jetty')
assert.equal(jettyCheck.ecosystem, 'Maven')
assert.equal(jettyCheck.package, 'org.eclipse.jetty:jetty-server')
assert.equal(jettyCheck.version, '10.0.18')
assert.ok(jettyCheck.vulnCount > 0, 'Jetty 10.0.18 应命中 OSV 漏洞')
assert.ok(jettyCheck.vulns.every((vuln) => typeof vuln.inKev === 'boolean' && typeof vuln.epss === 'string'))
assert.ok(assetScan.text.includes('首次巡检，已建立基线快照'))
assert.ok(assetScan.text.includes('服务指纹 OSV 核对'))
const assetMd = await readFile(assetReportPath, 'utf8')
assert.ok(assetMd.startsWith('# 授权资产扫描报告'))
assert.ok(assetMd.includes('SELFTEST-REF-001'))
assert.ok(assetMd.includes('非侵入式'))
assert.ok(assetMd.includes('## 与上次巡检对比'))
assert.ok(assetMd.includes('## 服务指纹 OSV 核对'))
assert.ok(assetMd.includes('org.eclipse.jetty:jetty-server'))
assert.equal(assetTool.output.presentationMeta({}, assetScan).kind, 'asset-scan')
console.log('[17] 授权资产扫描执行通过：', assetScan.text.slice(0, 100) + '…')

// [18] 巡检对比（新增/变化端口）、history=false、资产清单导出
const assetScanNoHistory = await assetTool.execute({
  path: assetScope,
  confirm: 'SELFTEST-REF-001',
  history: false,
})
assert.equal(assetScanNoHistory.historyPath, '', 'history=false 不应写快照')
assert.deepEqual(
  assetScanNoHistory.diff,
  { baseline: false, previousAt: '', added: [], removed: [], changed: [], unchanged: 0 },
  'history=false 不应做对比',
)
assert.equal(assetScanNoHistory.fingerprintChecks.length, 1, 'history=false 仍应做指纹核对')

// 在之前关闭的端口上启动第二个服务（nginx 指纹），再次扫描应检出新增端口
let assetServer2Header = 'nginx/1.18.0'
const assetServer2 = http.createServer((req, res) => {
  res.writeHead(200, { Server: assetServer2Header })
  res.end('ok')
})
await new Promise((resolvePromise) => assetServer2.listen(assetClosedPort, '127.0.0.1', resolvePromise))
const assetReport2Path = join(assetDir, 'asset-report-2.md')
const assetScan3 = await assetTool.execute({
  path: assetScope,
  confirm: 'SELFTEST-REF-001',
  output: assetReport2Path,
})
assert.deepEqual(Object.keys(assetScan3).sort(), ASSET_KEYS)
assert.equal(assetScan3.diff.baseline, false)
assert.equal(assetScan3.diff.previousAt, assetScan.finishedAt, '应与上一次快照时间对比')
assert.equal(assetScan3.diff.added.length, 1, '应检出 1 个新增开放端口')
assert.equal(assetScan3.diff.added[0].port, assetClosedPort)
assert.equal(assetScan3.diff.removed.length, 0)
assert.equal(assetScan3.diff.changed.length, 0)
assert.equal(assetScan3.diff.unchanged, 1)
assert.ok(
  assetScan3.fingerprintUnmapped.some((item) => item.includes('nginx 1.18.0')),
  'nginx 应被标注为 OSV 未覆盖',
)
const assetMd3 = await readFile(assetReport2Path, 'utf8')
assert.ok(assetMd3.includes('### 新增开放端口'))
assert.ok(assetMd3.includes('nginx/1.18.0'))

// 第二个服务更换 Server 指纹后再扫：同一端口应判定为“指纹变化”而非新增
assetServer2Header = 'selftest-asset-server/2.0'
const assetScan4 = await assetTool.execute({ path: assetScope, confirm: 'SELFTEST-REF-001' })
assert.equal(assetScan4.diff.added.length, 0)
assert.equal(assetScan4.diff.removed.length, 0)
assert.equal(assetScan4.diff.changed.length, 1)
assert.equal(assetScan4.diff.changed[0].port, assetClosedPort)
assert.ok(
  assetScan4.diff.changed[0].changes.some(
    (line) => line.includes('nginx/1.18.0') && line.includes('selftest-asset-server/2.0'),
  ),
  '应记录指纹变化前后值',
)
assert.equal(assetScan4.diff.unchanged, 1)
const historyFiles = (await readdir(join(assetDir, '.vuln-hunter-history'))).filter((name) => name.endsWith('.json'))
assert.equal(historyFiles.length, 1, '应只有 1 份历史快照文件')
const historyData = JSON.parse(
  await readFile(join(assetDir, '.vuln-hunter-history', historyFiles[0]), 'utf8'),
)
assert.equal(historyData.snapshots.length, 3, 'history=false 的扫描不应写入快照')

// 导出资产清单（CSV / JSON），且导出过程不能发包
const assetHitsBeforeExport = assetHits.length
const inventoryCsvPath = join(assetDir, 'inventory.csv')
const inventoryCsv = await inventoryTool.execute({ path: assetScope, output: inventoryCsvPath })
assert.deepEqual(Object.keys(inventoryCsv).sort(), INVENTORY_KEYS)
assert.equal(inventoryCsv.format, 'csv')
assert.equal(inventoryCsv.outputPath, inventoryCsvPath)
assert.equal(inventoryCsv.scanned, true)
assert.equal(inventoryCsv.rowCount, 2)
assert.equal(inventoryCsv.openPorts, 2)
const csvText = await readFile(inventoryCsvPath, 'utf8')
assert.ok(csvText.startsWith('\uFEFF资产名称,目标,地址,端口'), 'CSV 应带 BOM 与中文表头')
assert.ok(csvText.includes('Jetty(10.0.18)'))
assert.ok(csvText.includes('selftest-asset-server/2.0'))
const jettyRow = inventoryCsv.rows.find((row) => row.port === assetOpenPort)
assert.equal(jettyRow.status, '开放')
assert.equal(jettyRow.firstSeen, assetScan.finishedAt, '首次发现应指向第一次巡检')
assert.ok(jettyRow.lastSeen === assetScan4.finishedAt, '最近发现应指向最新一次巡检')
assert.equal(assetHits.length, assetHitsBeforeExport, '导出清单不能发起任何网络请求')

const inventoryJsonPath = join(assetDir, 'inventory.json')
const inventoryJson = await inventoryTool.execute({ path: assetScope, output: inventoryJsonPath })
assert.equal(inventoryJson.format, 'json')
const parsedInventory = JSON.parse(await readFile(inventoryJsonPath, 'utf8'))
assert.equal(parsedInventory.authorizationRef, 'SELFTEST-REF-001')
assert.equal(parsedInventory.rows.length, 2)
assert.equal(inventoryTool.output.presentationMeta({}, inventoryJson).kind, 'asset-inventory')
await assert.rejects(() => inventoryTool.execute({ path: '' }), /需要 path 参数/)
await assert.rejects(() => inventoryTool.execute({ path: assetScope, format: 'xml' }), /format 仅支持/)
await assert.rejects(() => inventoryTool.execute({ path: join(assetDir, 'missing.json') }), /读取授权范围文件失败/)
console.log('[18] 巡检对比与资产清单导出通过：', assetScan3.text.slice(0, 90) + '…')

// [19] 指纹映射扩容（新增中间件）与 asset_scan HTML 巡检卡片
const tornadoServer = http.createServer((req, res) => {
  res.writeHead(200, { Server: 'TornadoServer/6.4.0' })
  res.end('ok')
})
await new Promise((resolvePromise) => tornadoServer.listen(0, '127.0.0.1', resolvePromise))
const tornadoPort = tornadoServer.address().port
const coyoteServer = http.createServer((req, res) => {
  res.writeHead(200, { Server: 'Apache-Coyote/1.1' })
  res.end('ok')
})
await new Promise((resolvePromise) => coyoteServer.listen(0, '127.0.0.1', resolvePromise))
const coyotePort = coyoteServer.address().port
const scope19 = await writeAssetScope('scope-fingerprint.json', {
  authorizationRef: 'SELFTEST-REF-019',
  assets: [{ target: '127.0.0.1', name: '指纹扩展自测', ports: [tornadoPort, coyotePort] }],
})
const cardPath = join(assetDir, 'asset-card.html')
const scan19 = await assetTool.execute({
  path: scope19,
  confirm: 'SELFTEST-REF-019',
  output: cardPath,
  history: false,
})
assert.equal(scan19.openPorts, 2)
assert.equal(scan19.fingerprintChecks.length, 1, 'Tornado 应被映射并核对')
const tornadoCheck = scan19.fingerprintChecks[0]
assert.equal(tornadoCheck.product, 'Tornado')
assert.equal(tornadoCheck.ecosystem, 'PyPI')
assert.equal(tornadoCheck.package, 'tornado')
assert.equal(tornadoCheck.version, '6.4.0')
assert.ok(tornadoCheck.vulnCount > 0, 'Tornado 6.4.0 应命中 OSV 漏洞')
assert.ok(
  scan19.fingerprintUnmapped.some((item) => item.includes('Apache-Coyote') && item.includes('Tomcat')),
  'Apache-Coyote 应被标注为 Tomcat 未覆盖',
)
assert.equal(scan19.outputPath, cardPath)
const cardHtml = await readFile(cardPath, 'utf8')
assert.ok(cardHtml.startsWith('<!DOCTYPE html>'))
assert.ok(cardHtml.includes('<html lang="zh-CN">'))
assert.ok(cardHtml.includes('授权资产巡检卡片'))
assert.ok(cardHtml.includes('SELFTEST-REF-019'))
assert.ok(cardHtml.includes('TornadoServer/6.4.0'))
assert.ok(cardHtml.includes('Apache-Coyote/1.1'))
assert.ok(cardHtml.includes('prefers-color-scheme:dark'), 'HTML 卡片应支持深色模式')
assert.ok(cardHtml.includes('tornado'), 'HTML 卡片应包含指纹核对包名')
assert.ok(!/<(?:script|link|img|iframe)\b/i.test(cardHtml), 'HTML 卡片不应包含脚本或外部资源标签')
assert.ok(!/\bsrc\s*=\s*["']https?:/i.test(cardHtml) && !/url\(\s*["']?https?:/i.test(cardHtml), 'HTML 卡片不应加载外部资源')
await assert.rejects(
  () =>
    assetTool.execute({
      path: scope19,
      confirm: 'SELFTEST-REF-019',
      output: join(assetDir, 'x.txt'),
      history: false,
    }),
  /需要以 \.md 或 \.html 结尾/,
)
await new Promise((resolvePromise) => tornadoServer.close(resolvePromise))
await new Promise((resolvePromise) => coyoteServer.close(resolvePromise))
console.log('[19] 指纹映射扩充与 HTML 巡检卡片通过：', scan19.text.slice(0, 110) + '…')

// [20] 配置与暴露面风险（响应头 / 横幅 / 安全头）+ 生命周期（EOL）核对
const nginxEolServer = http.createServer((req, res) => {
  res.writeHead(200, { Server: 'nginx/1.18.0' })
  res.end('ok')
})
await new Promise((resolvePromise) => nginxEolServer.listen(0, '127.0.0.1', resolvePromise))
const nginxEolPort = nginxEolServer.address().port
const redisLikeServer = net.createServer((socket) => {
  socket.on('error', () => {})
  socket.once('data', () => {
    socket.end("-ERR unknown command 'HEAD', with args beginning with: '/' 'HTTP/1.1'\r\n")
  })
})
await new Promise((resolvePromise) => redisLikeServer.listen(0, '127.0.0.1', resolvePromise))
const redisLikePort = redisLikeServer.address().port
const mongoLikeServer = net.createServer((socket) => {
  socket.on('error', () => {})
  socket.once('data', () => {
    socket.end('It looks like you are trying to access MongoDB over HTTP on the native driver port.\r\n')
  })
})
await new Promise((resolvePromise) => mongoLikeServer.listen(0, '127.0.0.1', resolvePromise))
const mongoLikePort = mongoLikeServer.address().port
const dockerLikeServer = http.createServer((req, res) => {
  res.writeHead(404, {
    Server: 'Docker/24.0.7 (linux)',
    'Api-Version': '1.43',
    'Docker-Experimental': 'false',
  })
  res.end('')
})
await new Promise((resolvePromise) => dockerLikeServer.listen(0, '127.0.0.1', resolvePromise))
const dockerLikePort = dockerLikeServer.address().port
const sshLikeServer = net.createServer((socket) => {
  socket.on('error', () => {})
  socket.end('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n')
})
await new Promise((resolvePromise) => sshLikeServer.listen(0, '127.0.0.1', resolvePromise))
const sshLikePort = sshLikeServer.address().port
const combinedServer = http.createServer((req, res) => {
  res.writeHead(200, { Server: 'Apache/2.4.72 (Unix) OpenSSL/1.1.1k', 'X-Powered-By': 'PHP/7.4.30' })
  res.end('ok')
})
await new Promise((resolvePromise) => combinedServer.listen(0, '127.0.0.1', resolvePromise))
const combinedPort = combinedServer.address().port
// 原始 TCP 服务：探测端主动断开后服务端可能残留半关闭连接，关闭前先销毁，避免 close 等待
const trackSockets = (server) => {
  const sockets = new Set()
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })
  return () => {
    for (const socket of sockets) socket.destroy()
    return new Promise((resolvePromise) => server.close(resolvePromise))
  }
}
const closeRedisLike = trackSockets(redisLikeServer)
const closeMongoLike = trackSockets(mongoLikeServer)
const closeSshLike = trackSockets(sshLikeServer)

const scope20 = await writeAssetScope('scope-risk-eol.json', {
  authorizationRef: 'SELFTEST-REF-020',
  assets: [
    {
      target: '127.0.0.1',
      name: '风险与EOL自测',
      ports: [nginxEolPort, redisLikePort, mongoLikePort, dockerLikePort, sshLikePort, combinedPort],
    },
  ],
})
const riskMdPath = join(assetDir, 'asset-risk.md')
const scan20 = await assetTool.execute({
  path: scope20,
  confirm: 'SELFTEST-REF-020',
  output: riskMdPath,
  history: false,
})
assert.deepEqual(Object.keys(scan20).sort(), ASSET_KEYS)
assert.equal(scan20.openPorts, 6)
assert.ok(scan20.risks.length > 0, '应产出配置与暴露面风险')
for (const risk of scan20.risks) {
  assert.deepEqual(Object.keys(risk).sort(), ['address', 'category', 'detail', 'level', 'name', 'port', 'title'])
  assert.ok(['high', 'medium', 'low', 'info'].includes(risk.level))
}
const riskRank = { high: 3, medium: 2, low: 1, info: 0 }
for (let i = 1; i < scan20.risks.length; i += 1) {
  assert.ok(riskRank[scan20.risks[i - 1].level] >= riskRank[scan20.risks[i].level], '风险应按级别降序排列')
}
assert.equal(scan20.risks[0].level, 'high', '首位风险应为高风险')
const nginxPortEntry = scan20.results[0].ports.find((item) => item.port === nginxEolPort)
assert.deepEqual(nginxPortEntry.missingSecurityHeaders, [
  'Content-Security-Policy',
  'X-Frame-Options',
  'X-Content-Type-Options',
  'Referrer-Policy',
  'Permissions-Policy',
])
assert.equal(nginxPortEntry.tlsProtocol, '')
assert.equal(nginxPortEntry.tlsCipher, '')
assert.ok(
  scan20.risks.some(
    (risk) =>
      risk.category === 'headers' &&
      risk.port === nginxEolPort &&
      risk.level === 'medium' &&
      risk.title.includes('缺少安全响应头'),
  ),
  '缺少 CSP 应提示中风险安全响应头',
)
assert.ok(
  scan20.risks.some(
    (risk) =>
      risk.category === 'service' && risk.level === 'high' && risk.port === redisLikePort && risk.title.includes('Redis'),
  ),
  'Redis 横幅应识别为高风险暴露',
)
assert.ok(
  scan20.risks.some(
    (risk) =>
      risk.category === 'service' && risk.level === 'high' && risk.port === mongoLikePort && risk.title.includes('MongoDB'),
  ),
  'MongoDB 横幅应识别为高风险暴露',
)
assert.ok(
  scan20.risks.some(
    (risk) =>
      risk.category === 'service' &&
      risk.level === 'high' &&
      risk.port === dockerLikePort &&
      risk.title.includes('Docker'),
  ),
  'Docker 响应头应识别为高风险暴露',
)
const nginxEolCheck = scan20.eolChecks.find((check) => check.port === nginxEolPort)
assert.ok(nginxEolCheck, 'nginx 1.18.0 应进入 EOL 核对')
assert.equal(nginxEolCheck.product, 'nginx')
assert.equal(nginxEolCheck.version, '1.18.0')
assert.equal(nginxEolCheck.cycle, '1.18')
assert.equal(nginxEolCheck.status, 'eol')
assert.ok(nginxEolCheck.eolDate.startsWith('2021'), 'nginx 1.18 应于 2021 年 EOL')
const dockerEolCheck = scan20.eolChecks.find((check) => check.port === dockerLikePort)
assert.ok(dockerEolCheck, 'Docker 24.0.7 应进入 EOL 核对')
assert.equal(dockerEolCheck.product, 'Docker Engine')
assert.equal(dockerEolCheck.cycle, '24.0')
assert.equal(dockerEolCheck.status, 'eol')
assert.ok(scan20.eolUnsupported.some((item) => item.includes('OpenSSH 8.9p1')), 'OpenSSH 应提示未收录')
// 同一端口响应头里同时出现 Apache + OpenSSL + X-Powered-By PHP 时，三个产品都应分别核对
const combinedChecks = scan20.eolChecks.filter((check) => check.port === combinedPort)
assert.deepEqual(
  combinedChecks.map((check) => check.product).sort(),
  ['Apache HTTP Server', 'OpenSSL', 'PHP'],
  '同一端口应核对全部可映射的 EOL 产品',
)
const phpEol = combinedChecks.find((check) => check.product === 'PHP')
assert.equal(phpEol.version, '7.4.30')
assert.equal(phpEol.cycle, '7.4')
assert.equal(phpEol.status, 'eol')
assert.equal(phpEol.outdated, true, 'PHP 7.4.30 应低于周期最新 7.4.33')
const opensslEol = combinedChecks.find((check) => check.product === 'OpenSSL')
assert.equal(opensslEol.version, '1.1.1k')
assert.equal(opensslEol.cycle, '1.1.1')
assert.equal(opensslEol.status, 'eol')
assert.equal(opensslEol.outdated, true, 'OpenSSL 1.1.1k 应低于周期最新 1.1.1w')
const apacheEol = combinedChecks.find((check) => check.product === 'Apache HTTP Server')
assert.equal(apacheEol.cycle, '2.4')
assert.equal(apacheEol.status, 'supported', 'Apache 2.4 仍在支持期')
assert.ok(
  scan20.risks.some((risk) => risk.category === 'eol' && risk.title.includes('nginx 1.18.0 已停止维护')),
  'EOL 应汇总为风险项',
)
assert.ok(scan20.text.includes('配置与暴露面风险'))
assert.ok(scan20.text.includes('生命周期（EOL）核对'))
const riskMd = await readFile(riskMdPath, 'utf8')
assert.ok(riskMd.includes('## 配置与暴露面风险'))
assert.ok(riskMd.includes('## 生命周期（EOL）核对'))
assert.ok(riskMd.includes('疑似 Redis'))
assert.ok(riskMd.includes('nginx 1.18.0'))
assert.ok(riskMd.includes('endoflife.date'))
const riskHtmlPath = join(assetDir, 'asset-risk.html')
const scan20Html = await assetTool.execute({
  path: scope20,
  confirm: 'SELFTEST-REF-020',
  output: riskHtmlPath,
  history: false,
})
assert.equal(scan20Html.outputPath, riskHtmlPath)
const riskHtml = await readFile(riskHtmlPath, 'utf8')
assert.ok(riskHtml.startsWith('<!DOCTYPE html>'))
assert.ok(riskHtml.includes('配置与暴露面风险'))
assert.ok(riskHtml.includes('生命周期（EOL）核对'))
assert.ok(riskHtml.includes('已停止维护'))
assert.ok(riskHtml.includes('疑似 Redis'))
assert.ok(riskHtml.includes('缺失安全响应头'))
assert.ok(!/<(?:script|link|img|iframe)\b/i.test(riskHtml), '风险卡片不应包含脚本或外部资源标签')
for (const server of [nginxEolServer, dockerLikeServer, combinedServer]) {
  await new Promise((resolvePromise) => server.close(resolvePromise))
}
await closeRedisLike()
await closeMongoLike()
await closeSshLike()
console.log('[20] 配置与暴露面风险与 EOL 核对通过：', scan20.text.slice(0, 110) + '…')

// [21] 独立 CLI 与 CI 门禁：SARIF、--fail-on 退出码、忽略清单生效与过期恢复
const cliDir = await mkdtemp(join(tmpdir(), 'vuln-cli-'))
const cliPath = fileURLToPath(new URL('../bin/vuln-hunter.mjs', import.meta.url))
const pluginRoot = fileURLToPath(new URL('..', import.meta.url))
const runCli = (args) => spawnSync(process.execPath, [cliPath, ...args], { encoding: 'utf8', cwd: pluginRoot })
const pkgVersion = JSON.parse(await readFile(join(pluginRoot, 'package.json'), 'utf8')).version

const cliVersion = runCli(['--version'])
assert.equal(cliVersion.status, 0, cliVersion.stderr)
assert.equal(cliVersion.stdout.trim(), pkgVersion, '--version 应与 package.json 一致')

// SARIF + 门禁：演示清单有 1 条 KEV，--fail-on kev 应退出码 2
const sarifPath = join(cliDir, 'demo.sarif')
const cliSarif = runCli(['scan', fixture('package.json'), '--format', 'sarif', '--output', sarifPath, '--fail-on', 'kev'])
assert.equal(cliSarif.status, 2, `CLI SARIF 门禁应返回 2，实际 ${cliSarif.status}：${cliSarif.stderr}`)
assert.match(cliSarif.stderr, /门禁.*未通过/)
const sarif = JSON.parse(await readFile(sarifPath, 'utf8'))
assert.equal(sarif.version, '2.1.0')
assert.equal(sarif.runs[0].tool.driver.name, 'vuln-hunter')
assert.equal(sarif.runs[0].tool.driver.version, pkgVersion)
assert.ok(sarif.runs[0].results.length >= 30)
assert.ok(sarif.runs[0].tool.driver.rules.length >= 1)
assert.ok(sarif.runs[0].results.some((item) => item.level === 'error'))
assert.ok(
  sarif.runs[0].results.every(
    (item) => item.locations[0].physicalLocation.artifactLocation.uri === 'examples/vulnerable-app/package.json',
  ),
  'SARIF 位置应为仓库相对路径',
)
assert.ok(
  sarif.runs[0].results.every((item) => item.partialFingerprints['vulnHunter/v1'].length === 32),
  'SARIF 应带稳定指纹',
)

// JSON + 忽略清单：忽略所有 KEV 编号后门禁通过
const cliJson = runCli(['scan', fixture('package.json'), '--format', 'json', '--no-ignore'])
assert.equal(cliJson.status, 0, cliJson.stderr)
const scanJson = JSON.parse(cliJson.stdout)
assert.equal(scanJson.gate, null)
assert.ok(scanJson.vulnerable.length >= 5)
const kevIds = [
  ...new Set(scanJson.vulnerable.flatMap((item) => item.vulns.filter((vuln) => vuln.inKev).map((vuln) => vuln.id))),
]
assert.ok(kevIds.length >= 1, '演示清单应包含 KEV 漏洞')
const ignoreActive = join(cliDir, 'ignore-active.json')
await writeFile(
  ignoreActive,
  JSON.stringify({ ignore: kevIds.map((id) => ({ id, reason: '自检忽略', expires: '2099-12-31' })) }),
  'utf8',
)
const cliIgnored = runCli(['scan', fixture('package.json'), '--format', 'json', '--ignore', ignoreActive, '--fail-on', 'kev'])
assert.equal(cliIgnored.status, 0, cliIgnored.stderr)
const ignoredJson = JSON.parse(cliIgnored.stdout)
assert.equal(ignoredJson.gate.passed, true)
assert.equal(ignoredJson.ignored.length, kevIds.length)

// 忽略条目过期后自动恢复门禁
const ignoreExpired = join(cliDir, 'ignore-expired.json')
await writeFile(
  ignoreExpired,
  JSON.stringify({ ignore: kevIds.map((id) => ({ id, reason: '自检已过期', expires: '2000-01-01' })) }),
  'utf8',
)
const cliExpired = runCli([
  'scan',
  fixture('package.json'),
  '--format',
  'json',
  '--ignore',
  ignoreExpired,
  '--fail-on',
  'kev',
])
assert.equal(cliExpired.status, 2, cliExpired.stderr)
const expiredJson = JSON.parse(cliExpired.stdout)
assert.equal(expiredJson.gate.passed, false)
assert.equal(expiredJson.expiredIgnores.length, kevIds.length)
assert.equal(expiredJson.ignored.length, 0)
assert.match(cliExpired.stderr, /已过期/)

// Markdown 报告：忽略段 + 忽略条目；零依赖清单门禁通过
const reportMd = join(cliDir, 'cli-report.md')
const cliReport = runCli(['report', fixture('package.json'), '--ignore', ignoreActive, '--output', reportMd])
assert.equal(cliReport.status, 0, cliReport.stderr)
const cliReportText = await readFile(reportMd, 'utf8')
assert.ok(cliReportText.includes('## 已忽略的漏洞（忽略清单）'))
assert.ok(cliReportText.includes('自检忽略'))
const cliPass = runCli(['scan', join(pluginRoot, 'package.json'), '--fail-on', 'high'])
assert.equal(cliPass.status, 0, cliPass.stderr)

// 参数错误退出码 1；lookup 输出 JSON
assert.equal(runCli(['scan', fixture('package.json'), '--format', 'xml']).status, 1)
assert.equal(runCli(['bogus']).status, 1)
const cliLookup = runCli(['lookup', 'npm', 'lodash', '4.17.20', '--format', 'json'])
assert.equal(cliLookup.status, 0, cliLookup.stderr)
const lookupJson = JSON.parse(cliLookup.stdout)
assert.ok(lookupJson.vulns.length >= 1)
await rm(cliDir, { recursive: true, force: true })
console.log(
  '[21] 独立 CLI 与 CI 门禁通过：SARIF 结果',
  sarif.runs[0].results.length,
  '条；KEV 门禁忽略前/后/过期 = 2 → 0 → 2',
)

// [22] Webhook 通知：企业微信 / 钉钉 / 飞书 / 通用 JSON、触发条件与失败降级
const hookCalls = []
const hookServer = http.createServer((req, res) => {
  let body = ''
  req.on('data', (chunk) => {
    body += chunk
  })
  req.on('end', () => {
    hookCalls.push({ url: req.url, body })
    res.writeHead(200, { 'content-type': 'application/json' })
    if (req.url.startsWith('/fail')) {
      res.end(JSON.stringify({ errcode: 93000, errmsg: 'simulated failure' }))
    } else {
      res.end(JSON.stringify({ errcode: 0, errmsg: 'ok' }))
    }
  })
})
await new Promise((resolvePromise) => hookServer.listen(0, '127.0.0.1', resolvePromise))
const hookBase = `http://127.0.0.1:${hookServer.address().port}`

const hookAssetServer = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' })
  res.end('ok')
})
await new Promise((resolvePromise) => hookAssetServer.listen(0, '127.0.0.1', resolvePromise))
const hookPort = hookAssetServer.address().port
const hookProbe = net.createServer()
await new Promise((resolvePromise) => hookProbe.listen(0, '127.0.0.1', resolvePromise))
const hookClosedPort = hookProbe.address().port
await new Promise((resolvePromise) => hookProbe.close(resolvePromise))

const hookScope = await writeAssetScope('scope-hook.json', {
  authorizationRef: 'SELFTEST-HOOK-022',
  assets: [{ target: '127.0.0.1', name: 'Webhook自测', ports: [hookPort, hookClosedPort] }],
})
await assert.rejects(
  () => assetTool.execute({ path: hookScope, confirm: 'SELFTEST-HOOK-022', webhook: 'ftp://127.0.0.1/x' }),
  /http/,
)
await assert.rejects(
  () =>
    assetTool.execute({
      path: hookScope,
      confirm: 'SELFTEST-HOOK-022',
      webhook: `${hookBase}/x`,
      webhookType: 'wecom',
      webhookSecret: 's',
    }),
  /仅支持钉钉或飞书/,
)
const hookDry = await assetTool.execute({ path: hookScope, webhook: `${hookBase}/dry` })
assert.equal(hookDry.mode, 'dry-run')
assert.ok(hookDry.text.includes('dry-run 不会推送'))
assert.deepEqual(hookDry.notification, { attempted: false, sent: false, type: '', reasons: [], error: '' })
assert.deepEqual(Object.keys(hookDry.notification).sort(), ['attempted', 'error', 'reasons', 'sent', 'type'])
assert.equal(hookCalls.length, 0, 'dry-run 不应推送 Webhook')

const hookBaseline = await assetTool.execute({
  path: hookScope,
  confirm: 'SELFTEST-HOOK-022',
  webhook: `${hookBase}/baseline`,
})
assert.deepEqual(Object.keys(hookBaseline).sort(), ASSET_KEYS)
assert.equal(hookBaseline.diff.baseline, true)
assert.equal(hookBaseline.notification.attempted, false, '首次基线无新增/风险项时不应推送')
assert.equal(hookBaseline.notification.type, 'generic')
assert.ok(hookBaseline.text.includes('未推送'))
assert.equal(hookCalls.length, 0)

const hookAssetServer2 = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' })
  res.end('ok')
})
await new Promise((resolvePromise) => hookAssetServer2.listen(0, '127.0.0.1', resolvePromise))
const hookPort2 = hookAssetServer2.address().port
await writeAssetScope('scope-hook.json', {
  authorizationRef: 'SELFTEST-HOOK-022',
  assets: [{ target: '127.0.0.1', name: 'Webhook自测', ports: [hookPort, hookPort2, hookClosedPort] }],
})
const hookScan = await assetTool.execute({
  path: hookScope,
  confirm: 'SELFTEST-HOOK-022',
  webhook: `${hookBase}/new-port`,
})
assert.equal(hookScan.notification.attempted, true)
assert.equal(hookScan.notification.sent, true, hookScan.notification.error)
assert.equal(hookScan.notification.type, 'generic')
assert.equal(hookScan.notification.error, '')
assert.ok(hookScan.notification.reasons.some((reason) => reason.includes('新增开放端口')))
assert.ok(hookScan.text.includes('Webhook 已推送'))
assert.equal(hookCalls.length, 1)
const hookGeneric = JSON.parse(hookCalls[0].body)
assert.equal(hookGeneric.event, 'asset_scan')
assert.equal(hookGeneric.authorizationRef, 'SELFTEST-HOOK-022')
assert.equal(hookGeneric.newPorts.length, 1)
assert.equal(hookGeneric.newPorts[0].port, hookPort2)
assert.ok(hookGeneric.reasons.some((reason) => reason.includes('新增开放端口')))
assert.ok(hookGeneric.markdown.includes('需要关注'))

const hookWecom = await assetTool.execute({
  path: hookScope,
  confirm: 'SELFTEST-HOOK-022',
  history: false,
  webhook: `${hookBase}/wecom`,
  webhookType: 'wecom',
  webhookAlways: true,
})
assert.equal(hookWecom.notification.sent, true, hookWecom.notification.error)
assert.equal(hookWecom.notification.type, 'wecom')
const hookWecomBody = JSON.parse(hookCalls[hookCalls.length - 1].body)
assert.equal(hookWecomBody.msgtype, 'markdown')
assert.ok(hookWecomBody.markdown.content.includes('资产巡检日报'))
assert.ok(Buffer.byteLength(hookWecomBody.markdown.content, 'utf8') <= 4096)

const hookDing = await assetTool.execute({
  path: hookScope,
  confirm: 'SELFTEST-HOOK-022',
  history: false,
  webhook: `${hookBase}/ding?access_token=test`,
  webhookType: 'dingtalk',
  webhookSecret: 'SECselftest',
  webhookAlways: true,
})
assert.equal(hookDing.notification.sent, true, hookDing.notification.error)
assert.equal(hookDing.notification.type, 'dingtalk')
const hookDingCall = hookCalls[hookCalls.length - 1]
const hookDingUrl = new URL(hookDingCall.url, hookBase)
assert.ok(hookDingUrl.searchParams.get('timestamp'), '钉钉加签应带 timestamp')
assert.ok(hookDingUrl.searchParams.get('sign'), '钉钉加签应带 sign')
assert.equal(hookDingUrl.searchParams.get('access_token'), 'test')
const hookDingBody = JSON.parse(hookDingCall.body)
assert.equal(hookDingBody.msgtype, 'markdown')
assert.ok(hookDingBody.markdown.title.startsWith('资产巡检'))

const hookFeishu = await assetTool.execute({
  path: hookScope,
  confirm: 'SELFTEST-HOOK-022',
  history: false,
  webhook: `${hookBase}/feishu`,
  webhookType: 'feishu',
  webhookSecret: 'SECselftest',
  webhookAlways: true,
})
assert.equal(hookFeishu.notification.sent, true, hookFeishu.notification.error)
const hookFeishuBody = JSON.parse(hookCalls[hookCalls.length - 1].body)
assert.equal(hookFeishuBody.msg_type, 'interactive')
assert.ok(hookFeishuBody.timestamp && hookFeishuBody.sign, '飞书加签应带 timestamp 与 sign')
assert.ok(hookFeishuBody.card.elements[0].content.length > 0)

const hookFail = await assetTool.execute({
  path: hookScope,
  confirm: 'SELFTEST-HOOK-022',
  history: false,
  webhook: `${hookBase}/fail`,
  webhookAlways: true,
})
assert.equal(hookFail.notification.attempted, true)
assert.equal(hookFail.notification.sent, false)
assert.match(hookFail.notification.error, /错误码 93000/)
assert.ok(hookFail.text.includes('Webhook 推送失败'))
assert.equal(hookFail.openPorts, 2, 'Webhook 失败不应影响扫描结果')

const watchPath = fileURLToPath(new URL('./asset-watch.mjs', import.meta.url))
const watchBad = spawnSync(
  process.execPath,
  [watchPath, hookScope, '--confirm', 'SELFTEST-HOOK-022', '--webhook', 'ftp://bad'],
  { encoding: 'utf8' },
)
assert.equal(watchBad.status, 1)
assert.match(watchBad.stderr, /webhook/)
for (const server of [hookAssetServer, hookAssetServer2, hookServer]) {
  await new Promise((resolvePromise) => {
    server.close(resolvePromise)
    server.closeAllConnections?.()
  })
}
console.log(
  '[22] Webhook 通知通过：通用 JSON / 企业微信 / 钉钉加签 / 飞书卡片 / dry-run 与失败降级',
  `（捕获 ${hookCalls.length} 次推送请求）`,
)

// [23] 范围缺口闭环：未授权公网目标不拖垮其余目标，显式进入风险/报告/卡片/Webhook；公网暴露风险上调；VNC 横幅识别
const gapScope = await writeAssetScope('scope-gap-023.json', {
  authorizationRef: 'SELFTEST-GAP-023',
  assets: [
    { target: '127.0.0.1', name: '内网自测', ports: [assetOpenPort] },
    { target: '149.0.0.28', name: '疑似公网主机', ports: [16900] },
  ],
})
const gapDry = await assetTool.execute({ path: gapScope })
assert.equal(gapDry.mode, 'dry-run')
assert.equal(gapDry.plannedHosts, 1, '内网目标仍应可规划，不能被单个公网目标拖垮')
assert.equal(gapDry.scopeGaps.length, 1)
assert.equal(gapDry.scopeGaps[0].address, '149.0.0.28')
const gapHookCalls = []
const gapHookServer = http.createServer((req, res) => {
  let body = ''
  req.on('data', (chunk) => {
    body += chunk
  })
  req.on('end', () => {
    gapHookCalls.push(body)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ errcode: 0 }))
  })
})
await new Promise((resolvePromise) => gapHookServer.listen(0, '127.0.0.1', resolvePromise))
const gapHookBase = `http://127.0.0.1:${gapHookServer.address().port}`
const gapCardPath = join(assetDir, 'asset-card-gap-023.html')
const gapScan = await assetTool.execute({
  path: gapScope,
  confirm: 'SELFTEST-GAP-023',
  output: gapCardPath,
  webhook: `${gapHookBase}/gap`,
})
assert.deepEqual(Object.keys(gapScan).sort(), ASSET_KEYS)
assert.equal(gapScan.plannedHosts, 1)
assert.equal(gapScan.executedChecks, 1, '只应扫描内网目标，不能向公网缺口发包')
assert.equal(gapScan.results.length, 1)
assert.equal(gapScan.results[0].address, '127.0.0.1')
assert.equal(gapScan.results[0].isPublic, false)
assert.equal(gapScan.openPorts, 1)
assert.equal(gapScan.scopeGaps.length, 1)
assert.equal(gapScan.scopeGaps[0].address, '149.0.0.28')
assert.equal(gapScan.scopeGaps[0].reason, 'public-not-authorized')
const gapRisk = gapScan.risks.find((risk) => risk.category === 'scope')
assert.ok(gapRisk, '范围缺口必须进入 risks')
assert.equal(gapRisk.level, 'high')
assert.equal(gapRisk.address, '149.0.0.28')
assert.ok(gapScan.text.includes('范围缺口') && gapScan.text.includes('149.0.0.28'))
assert.equal(gapScan.notification.sent, true, gapScan.notification.error)
assert.ok(
  gapScan.notification.reasons.some((reason) => reason.includes('范围缺口')),
  '范围缺口应触发 Webhook 推送',
)
const gapGeneric = JSON.parse(gapHookCalls[0])
assert.equal(gapGeneric.scopeGaps.length, 1)
assert.equal(gapGeneric.scopeGaps[0].address, '149.0.0.28')
const gapCardHtml = await readFile(gapCardPath, 'utf8')
assert.ok(gapCardHtml.includes('范围缺口'))
assert.ok(gapCardHtml.includes('149.0.0.28'))
assert.ok(gapCardHtml.includes('allowPublic'), '卡片应给出关闭范围缺口的操作方式')
// 全部目标都是公网未授权时：不发包、不写历史快照，但 dry-run 与扫描都显式暴露缺口
const onlyGapScope = await writeAssetScope('scope-only-gap-023.json', {
  authorizationRef: 'SELFTEST-GAP-023B',
  assets: [{ target: '149.0.0.28', ports: [16900] }],
})
const onlyGapDry = await assetTool.execute({ path: onlyGapScope })
assert.equal(onlyGapDry.plannedHosts, 0)
assert.equal(onlyGapDry.scopeGaps.length, 1)
const onlyGapScan = await assetTool.execute({ path: onlyGapScope, confirm: 'SELFTEST-GAP-023B', history: true })
assert.equal(onlyGapScan.mode, 'scanned')
assert.equal(onlyGapScan.executedChecks, 0)
assert.equal(onlyGapScan.historyPath, '', '没有可扫描目标时不应写入空快照污染历史')
assert.equal(onlyGapScan.scopeGaps.length, 1)
assert.ok(onlyGapScan.risks.some((risk) => risk.category === 'scope'))
// 公网暴露风险上调（纯函数验证，不发起任何网络请求）
const vncEntry = {
  port: 16900,
  protocol: 'banner',
  httpStatus: 0,
  httpServer: '',
  tlsSubject: '',
  tlsIssuer: '',
  tlsValidTo: '',
  tlsDaysLeft: 0,
  tlsProtocol: '',
  tlsCipher: '',
  missingSecurityHeaders: [],
  banner: 'RFB 003.008',
}
const privateVnc = collectPortRisks({ name: '内网VNC', address: '10.0.0.5', isPublic: false }, vncEntry)
const publicVnc = collectPortRisks({ name: '公网VNC', address: '149.0.0.28', isPublic: true }, vncEntry)
assert.equal(privateVnc.find((risk) => risk.category === 'service')?.level, 'high')
assert.equal(publicVnc.find((risk) => risk.category === 'service')?.level, 'critical')
assert.ok(publicVnc.find((risk) => risk.category === 'service').title.includes('VNC'))
const rdpEntry = { ...vncEntry, port: 3389, protocol: 'tcp', banner: '' }
assert.equal(
  collectPortRisks({ name: 'x', address: '10.0.0.5', isPublic: false }, rdpEntry).find((risk) => risk.category === 'port')
    ?.level,
  'info',
)
assert.equal(
  collectPortRisks({ name: 'x', address: '149.0.0.28', isPublic: true }, rdpEntry).find((risk) => risk.category === 'port')
    ?.level,
  'medium',
)
const tlsOldEntry = {
  ...vncEntry,
  port: 443,
  protocol: 'https',
  banner: '',
  tlsProtocol: 'TLSv1',
  tlsCipher: 'AES128-SHA',
}
const oldTlsRisk = (risks) => risks.find((risk) => risk.category === 'tls' && risk.title.includes('协议'))
assert.equal(oldTlsRisk(collectPortRisks({ name: 'x', address: '10.0.0.5', isPublic: false }, tlsOldEntry))?.level, 'high')
assert.equal(
  oldTlsRisk(collectPortRisks({ name: 'x', address: '149.0.0.28', isPublic: true }, tlsOldEntry))?.level,
  'critical',
)
await new Promise((resolvePromise) => {
  gapHookServer.close(resolvePromise)
  gapHookServer.closeAllConnections?.()
})
console.log(
  '[23] 范围缺口闭环与公网风险上调通过：149.0.0.28 缺口进入风险/报告/卡片/Webhook，VNC 公网暴露由 high 升为 critical',
)

// [24] 趋势看板：多快照汇总、内联 SVG 图表、旧快照兼容、默认输出路径与无快照报错
const dashPath = join(assetDir, 'trend-dashboard.html')
const dash = await dashboardTool.execute({ path: assetScope, output: dashPath })
assert.deepEqual(
  Object.keys(dash).sort(),
  [
    'text',
    'outputPath',
    'scope',
    'authorizedBy',
    'authorizationRef',
    'validFrom',
    'validUntil',
    'expired',
    'snapshotCount',
    'firstScanAt',
    'lastScanAt',
    'openPorts',
    'riskCounts',
    'eolIssues',
    'scopeGaps',
    'historyPath',
  ].sort(),
)
assert.equal(dash.snapshotCount, 3)
assert.equal(dash.openPorts, 2)
assert.equal(dash.outputPath, dashPath)
assert.equal(dash.expired, false)
assert.ok(dash.historyPath.includes('.vuln-hunter-history'))
assert.deepEqual(Object.keys(dash.riskCounts).sort(), ['critical', 'high', 'info', 'low', 'medium'])
assert.ok(dash.text.includes('未发送任何网络请求'))
const dashHtml = await readFile(dashPath, 'utf8')
assert.ok(dashHtml.startsWith('<!DOCTYPE html>'))
assert.ok(dashHtml.includes('开放端口趋势'))
assert.ok(dashHtml.includes('风险等级趋势'))
assert.ok(dashHtml.includes('端口生命周期'))
assert.ok((dashHtml.match(/<svg/g) || []).length >= 2, '看板应包含至少 2 个内联 SVG 图表')
assert.ok(dashHtml.includes('Jetty(10.0.18)'))
assert.ok(dashHtml.includes('prefers-color-scheme:dark'), '看板应支持深色模式')
assert.ok(!/<(?:script|link|img|iframe)\b/i.test(dashHtml), '看板不应包含脚本或外部资源标签')
assert.ok(!/https?:\/\//i.test(dashHtml), '看板不应引用任何外部地址')
assert.equal(dashboardTool.output.presentationMeta({}, dash).kind, 'asset-dashboard')
// 巡检卡片内嵌最近趋势（不再是一次性快照）
const trendCardPath = join(assetDir, 'asset-card-trend-024.html')
const trendScan = await assetTool.execute({ path: assetScope, confirm: 'SELFTEST-REF-001', output: trendCardPath })
assert.equal(trendScan.mode, 'scanned')
const trendCard = await readFile(trendCardPath, 'utf8')
assert.ok(trendCard.includes('巡检趋势') && trendCard.includes('<svg'), '巡检卡片应内嵌最近趋势图')
// 模拟 v0.12 旧快照（没有 summary）：看板仍可生成并标注“早期快照”，同时验证默认输出路径
const assetHistoryFileNow = join(assetDir, '.vuln-hunter-history', historyFiles[0])
const rawHistory = JSON.parse(await readFile(assetHistoryFileNow, 'utf8'))
delete rawHistory.snapshots[0].summary
await writeFile(assetHistoryFileNow, JSON.stringify(rawHistory, null, 2), 'utf8')
const dashLegacy = await dashboardTool.execute({ path: assetScope })
assert.ok(dashLegacy.outputPath.endsWith('scope-dashboard.html'), '省略 output 时应写到清单同目录 <清单名>-dashboard.html')
assert.equal(dashLegacy.snapshotCount, 4)
const dashLegacyHtml = await readFile(dashLegacy.outputPath, 'utf8')
assert.ok(dashLegacyHtml.includes('早期快照'), '旧版本无 summary 的快照应被兼容并标注')
const emptyDashScope = await writeAssetScope('scope-no-history-024.json', {
  assets: [{ target: '127.0.0.1', ports: [80] }],
})
await assert.rejects(() => dashboardTool.execute({ path: emptyDashScope }), /尚无巡检历史快照/)
await assert.rejects(() => dashboardTool.execute({ path: assetScope, output: join(assetDir, 'x.txt') }), /\.html/)
await assert.rejects(() => dashboardTool.execute({ path: '' }), /需要 path 参数/)
console.log(
  '[24] 趋势看板通过：',
  `${dash.snapshotCount} 次快照 / 2 个 SVG 图表 / 旧快照兼容 / 卡片内嵌趋势`,
)

// [25] 常驻巡检循环、看板联动、定时任务预览与 CLI scope/dashboard 命令
const watchDir = join(assetDir, 'watch-025')
await mkdir(watchDir, { recursive: true })
const watchServer = http.createServer((req, res) => {
  res.writeHead(200, { Server: 'watch-selftest/1.0' })
  res.end('ok')
})
await new Promise((resolvePromise) => watchServer.listen(0, '127.0.0.1', resolvePromise))
const watchPort = watchServer.address().port
const watchScopePath = join(watchDir, 'watch-scope.json')
await writeFile(
  watchScopePath,
  JSON.stringify({
    ...assetScopeBase,
    authorizationRef: 'SELFTEST-WATCH-025',
    assets: [{ target: '127.0.0.1', name: '常驻自测', ports: [watchPort] }],
  }),
  'utf8',
)
const watchRun = spawnSync(
  process.execPath,
  [
    watchPath,
    watchScopePath,
    '--confirm',
    'SELFTEST-WATCH-025',
    '--watch',
    '--every',
    '1s',
    '--max-runs',
    '2',
    '--json',
    '--dashboard',
  ],
  { encoding: 'utf8', timeout: 60000 },
)
assert.equal(watchRun.status, 0, watchRun.stderr)
const watchRoundLines = watchRun.stdout.split(/\r?\n/).filter((line) => line.trim().startsWith('{'))
assert.equal(watchRoundLines.length, 2, '常驻 2 轮应输出 2 行 JSON')
const watchRound1 = JSON.parse(watchRoundLines[0])
const watchRound2 = JSON.parse(watchRoundLines[1])
assert.equal(watchRound1.mode, 'scanned')
assert.equal(watchRound1.openPorts, 1)
assert.equal(watchRound2.diff.baseline, false, '第二轮应基于第一轮快照做对比')
assert.ok(watchRound1.dashboardPath && watchRound1.dashboardPath.endsWith('watch-scope-dashboard.html'))
assert.equal(watchRound2.dashboardPath, watchRound1.dashboardPath)
const watchDashHtml = await readFile(watchRound2.dashboardPath, 'utf8')
assert.ok(watchDashHtml.includes('开放端口趋势') && watchDashHtml.includes('2 次'), '常驻每轮应刷新趋势看板')
// 一次性 CLI 也可带 --dashboard
const oneShotDash = spawnSync(
  process.execPath,
  [watchPath, watchScopePath, '--confirm', 'SELFTEST-WATCH-025', '--dashboard', '--json'],
  { encoding: 'utf8' },
)
assert.equal(oneShotDash.status, 0, oneShotDash.stderr)
const oneShotDashJson = JSON.parse(oneShotDash.stdout)
assert.equal(oneShotDashJson.mode, 'scanned')
assert.ok(oneShotDashJson.dashboardPath && oneShotDashJson.dashboardPath.endsWith('watch-scope-dashboard.html'))
// 定时任务预览（不真正注册）
const badEvery = spawnSync(
  process.execPath,
  [watchPath, watchScopePath, '--confirm', 'SELFTEST-WATCH-025', '--print-task', '--every', '15x'],
  { encoding: 'utf8' },
)
assert.equal(badEvery.status, 1)
assert.match(badEvery.stderr, /--every/)
const taskPreview = spawnSync(
  process.execPath,
  [
    watchPath,
    watchScopePath,
    '--confirm',
    'SELFTEST-WATCH-025',
    '--print-task',
    '--every',
    '15m',
    '--task-name',
    'vuln-hunter-selftest-task',
  ],
  { encoding: 'utf8' },
)
assert.equal(taskPreview.status, 0, taskPreview.stderr)
assert.ok(taskPreview.stdout.includes('vuln-hunter-selftest-task'))
assert.ok(taskPreview.stdout.includes(watchScopePath))
assert.ok(taskPreview.stdout.includes('--confirm') && taskPreview.stdout.includes('--dashboard'))
if (process.platform === 'win32') {
  assert.ok(taskPreview.stdout.includes('schtasks'))
  assert.ok(taskPreview.stdout.includes('/SC MINUTE /MO 15'))
} else if (process.platform === 'darwin') {
  assert.ok(taskPreview.stdout.includes('LaunchAgent'))
} else {
  assert.ok(taskPreview.stdout.includes('crontab'))
}
const noConfirmTask = spawnSync(process.execPath, [watchPath, watchScopePath, '--install-task'], {
  encoding: 'utf8',
})
assert.equal(noConfirmTask.status, 1)
assert.match(noConfirmTask.stderr, /--confirm/)
// CLI scope / dashboard 命令
const cliBinPath = fileURLToPath(new URL('../bin/vuln-hunter.mjs', import.meta.url))
const scopeCli = spawnSync(process.execPath, [cliBinPath, 'scope', gapScope, '--json'], { encoding: 'utf8' })
assert.equal(scopeCli.status, 0, scopeCli.stderr)
const scopeCliJson = JSON.parse(scopeCli.stdout)
assert.equal(scopeCliJson.plannedHosts, 1)
assert.equal(scopeCliJson.assets.length, 1)
assert.equal(scopeCliJson.scopeGaps.length, 1)
assert.equal(scopeCliJson.scopeGaps[0].address, '149.0.0.28')
const dashCliOut = join(watchDir, 'cli-dashboard.html')
const dashCli = spawnSync(process.execPath, [cliBinPath, 'dashboard', watchScopePath, '--output', dashCliOut], {
  encoding: 'utf8',
})
assert.equal(dashCli.status, 0, dashCli.stderr)
assert.ok(dashCli.stdout.includes('cli-dashboard.html'))
const dashCliHtml = await readFile(dashCliOut, 'utf8')
assert.ok(dashCliHtml.includes('开放端口趋势'))
await new Promise((resolvePromise) => {
  watchServer.close(resolvePromise)
  watchServer.closeAllConnections?.()
})
console.log(
  '[25] 常驻巡检与定时任务通过：2 轮循环 / 每轮刷新看板 / 定时任务预览 / CLI scope 与 dashboard',
)

await new Promise((resolvePromise) => assetServer.close(resolvePromise))
await new Promise((resolvePromise) => assetServer2.close(resolvePromise))
await rm(assetDir, { recursive: true, force: true })
console.log('自检全部通过')
