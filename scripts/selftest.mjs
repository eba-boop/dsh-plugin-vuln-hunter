/**
 * 本地自检：不依赖 dsh 宿主，直接调用插件注册的工具验证核心逻辑。
 * 运行：node scripts/selftest.mjs
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, stat, unlink, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { basename as basenameOf, join } from 'node:path'
import { spawnSync } from 'node:child_process'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'
import {
  EOL_RULES,
  VERIFIED_EOL_SLUGS,
  apply,
  buildMarkdown,
  classifyTlsProbeError,
  collectPortRisks,
  matchEolCycle,
  matchOsEolCycle,
  normalizeFileVersion,
  parseLocalFingerprint,
  probeTlsVersions,
  runScan,
  summarizeLocalListeners,
  truncateDeps,
} from '../index.js'

const fixture = (name) => fileURLToPath(new URL(`../examples/vulnerable-app/${name}`, import.meta.url))
const newFixture = (rel) => fileURLToPath(new URL(`../examples/fixtures/${rel}`, import.meta.url))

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
    ['failed', 'kind', 'manifest', 'meta', 'scanned', 'skipped', 'text', 'vulnerable'],
  )
  assert.equal(typeof value.text, 'string')
  assert.equal(typeof value.manifest, 'string')
  assert.equal(typeof value.kind, 'string')
  assert.equal(typeof value.meta, 'object')
  assert.equal(typeof value.scanned, 'number')
  assert.ok(Array.isArray(value.skipped))
  assert.ok(Array.isArray(value.failed))
  assert.ok(Array.isArray(value.vulnerable))
  for (const item of value.vulnerable) {
    const keys = Object.keys(item).sort()
    const baseKeys = ['ecosystem', 'package', 'severity', 'version', 'vulns']
    for (const key of baseKeys) assert.ok(keys.includes(key), `vulnerable 项缺少字段 ${key}`)
    const extras = keys.filter((key) => !baseKeys.includes(key))
    assert.ok(
      extras.every((key) => ['commands', 'overrideTemplate', 'parents'].includes(key)),
      `vulnerable 项出现未声明字段：${extras.join(',')}`,
    )
    if ('parents' in item) assert.ok(Array.isArray(item.parents) && item.parents.every((p) => typeof p === 'string'))
    if ('commands' in item) assert.ok(Array.isArray(item.commands) && item.commands.every((c) => typeof c === 'string'))
    if ('overrideTemplate' in item) assert.equal(typeof item.overrideTemplate, 'string')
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
await assert.rejects(() => scanTool.execute({ path: fixture('package.json').replace('package.json', 'pom.xml') }), /暂不支持/)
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

// [14] 版本表达语义：>= / > 抽出下界查询；* / latest 跳过并提示；workspace/link/file 本地包不查询；git/URL 落跳过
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
      dependencies: {
        lodash: '4.17.20',
        'some-range': '>=1.0.0 <2.0.0',
        'caret-range': '>4.17.0',
        'star-pkg': '*',
        'latest-pkg': 'latest',
        'ws-pkg': 'workspace:*',
        'link-pkg': 'link:../link-pkg',
        'git-pkg': 'git+https://github.com/example/git-pkg.git',
      },
    },
    null,
    2,
  ),
  'utf8',
)
const rangeScan = await scanTool.execute({ path: rangeManifest })
assertMatchesScanSchema(rangeScan)
assert.equal(rangeScan.scanned, 3, 'lodash + >= 下界（some-range@1.0.0）+ > 下界（caret-range@4.17.0）')
assert.ok(rangeScan.vulnerable.some((item) => item.package === 'lodash' && item.version === '4.17.20'))
assert.ok(rangeScan.skipped.some((item) => item.startsWith('star-pkg')), '* 应被跳过')
assert.ok(rangeScan.skipped.some((item) => item.startsWith('latest-pkg')), 'latest 应被跳过')
assert.ok(
  rangeScan.skipped.some((item) => item.startsWith('git-pkg') && item.includes('非 registry')),
  'git 来源应标注非 registry',
)
assert.ok(
  !rangeScan.skipped.some((item) => item.startsWith('ws-pkg') || item.startsWith('link-pkg')),
  '本地包不应进入 skipped',
)
assert.ok(rangeScan.meta.localDeps.some((item) => item.startsWith('ws-pkg')), 'workspace: 应记入 localDeps')
assert.ok(rangeScan.meta.localDeps.some((item) => item.startsWith('link-pkg')), 'link: 应记入 localDeps')
assert.equal(rangeScan.meta.local, 2)
assert.equal(rangeScan.meta.rangeDeps.length, 2, '>= 与 > 两个范围声明按下界查询')
assert.ok(
  rangeScan.meta.rangeDeps.some((item) => item.includes('some-range@1.0.0') && item.includes('按下界查询')),
  'rangeDeps 应标注声明与按下界查询',
)
assert.ok(rangeScan.text.includes('范围声明'), '摘要应说明范围声明按下界查询')
assert.ok(rangeScan.text.includes('无法定位实际版本'), '存在 * / latest 时应提示扫描同目录 lockfile')
assert.equal(rangeScan.meta.suggestion, undefined, '同目录无 lockfile 时不应有 suggestion')
const rangeReportPath = join(rangeDir, 'report.md')
await reportTool.execute({ path: rangeManifest, output: rangeReportPath })
const rangeReport = await readFile(rangeReportPath, 'utf8')
assert.ok(rangeReport.includes('## 跳过的条目'), '报告应列出跳过条目')
assert.ok(rangeReport.includes('## 范围声明（按下界版本查询）'), '报告应列出范围声明')
assert.ok(rangeReport.includes('## 本地 / 工作区包（未查询 OSV）'), '报告应列出本地包')
await rm(rangeDir, { recursive: true, force: true })
// 同目录存在 lockfile 时 package.json 扫描应提示改扫
const besideDir = join(tmpdir(), `vuln-beside-selftest-${Date.now()}`)
await mkdir(besideDir, { recursive: true })
await writeFile(
  join(besideDir, 'package.json'),
  JSON.stringify({ name: 'beside', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } }),
  'utf8',
)
await writeFile(join(besideDir, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\n", 'utf8')
const besideScan = await scanTool.execute({ path: join(besideDir, 'package.json') })
assert.ok(
  besideScan.meta.suggestion && besideScan.meta.suggestion.includes('pnpm-lock.yaml'),
  '应提示同目录 pnpm-lock.yaml',
)
assert.ok(besideScan.meta.suggestion.includes('传递依赖'))
assert.ok(besideScan.text.includes('建议改扫'), '摘要应输出改扫建议')
await rm(besideDir, { recursive: true, force: true })
console.log('[14] 版本表达语义与同目录 lockfile 提示通过：>= / > 按下界、* / latest 跳过、本地包不查询 OSV')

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
  'deepProbes',
  'diff',
  'eolChecks',
  'eolUnknown',
  'eolUnsupported',
  'executedChecks',
  'fingerprintChecks',
  'fingerprintUnmapped',
  'finishedAt',
  'historyPath',
  'localSurface',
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

// [26] pnpm-lock.yaml（v9 与 v6）：packages 全量、snapshots 不重复、peer 后缀剥离、本地/URL 分类、引入方反查
const pnpmV9 = await scanTool.execute({ path: newFixture('pnpm-v9/pnpm-lock.yaml') })
assertMatchesScanSchema(pnpmV9)
assert.equal(pnpmV9.kind, 'pnpm-lock')
assert.equal(pnpmV9.scanned, 6)
assert.equal(pnpmV9.meta.lockfileVersion, 9)
assert.equal(pnpmV9.meta.lockLabel, 'pnpm-lock v9')
assert.equal(pnpmV9.meta.direct, 4)
assert.equal(pnpmV9.meta.transitive, 2)
assert.equal(pnpmV9.meta.local, 1)
assert.ok(pnpmV9.meta.localDeps.some((item) => item.startsWith('local-pkg')))
assert.equal(pnpmV9.skipped.length, 1, '仅 URL 版本落 skipped（snapshots 不重复计数）')
assert.ok(pnpmV9.skipped[0].startsWith('url-pkg') && pnpmV9.skipped[0].includes('非 registry'))
assert.ok(!pnpmV9.skipped.some((item) => item.startsWith('local-pkg')), '本地包不应进入 skipped')
assert.ok(pnpmV9.text.includes('pnpm-lock v9'), '摘要应标注 pnpm-lock v9')
assert.ok(pnpmV9.text.includes('直接 4 个 / 传递 2 个'), '摘要应标注直接/传递数量')
assert.ok(pnpmV9.text.includes('本地包 1 个'))
const pnpmZod = pnpmV9.vulnerable.find((item) => item.package === 'zod')
assert.ok(pnpmZod && pnpmZod.version === '3.25.76', 'zod@3.25.76 应被扫出（peer 后缀已剥离）')
assert.ok(pnpmZod.vulns.some((vuln) => vuln.id === 'GHSA-mrhx-c7xc-m3w5'))
assert.ok(
  !pnpmV9.vulnerable.some((item) => item.package === 'zod' && item.version === '4.6.7'),
  'zod@4.6.7 干净，不应命中',
)
assert.ok(pnpmV9.vulnerable.some((item) => item.package === 'lodash' && item.version === '4.17.20'))
assert.ok(
  !pnpmV9.vulnerable.some((item) => item.package === 'zod' && item.version === '4.6.7') &&
    !pnpmV9.vulnerable.some((item) => item.package === '@scope/clean') &&
    !pnpmV9.failed.some((item) => item.startsWith('@scope/clean@') || item.startsWith('zod@4.6.7')),
  '干净版本应被扫描且不命中',
)
assert.ok(pnpmZod.parents.includes('根依赖') && pnpmZod.parents.includes('@scope/parent@1.0.0'), '应反查 zod 的引入方')
assert.ok(
  pnpmZod.commands.some((cmd) => cmd.startsWith('pnpm update zod@')) &&
    pnpmZod.commands.includes('pnpm why zod'),
  '应给出 pnpm 升级与排查命令',
)
assert.ok(
  pnpmZod.overrideTemplate.includes('"pnpm"') && pnpmZod.overrideTemplate.includes('"overrides"'),
  '应给出 pnpm.overrides 片段',
)
const pnpmV6 = await scanTool.execute({ path: newFixture('pnpm-v6/pnpm-lock.yaml') })
assertMatchesScanSchema(pnpmV6)
assert.equal(pnpmV6.kind, 'pnpm-lock')
assert.equal(pnpmV6.scanned, 2, 'v6 带前导 / 与 peer 后缀的键应正确解析为 left-pad@1.3.0 与 is-number@7.0.0')
assert.equal(pnpmV6.meta.lockfileVersion, 6)
assert.equal(pnpmV6.meta.lockLabel, 'pnpm-lock v6')
assert.equal(pnpmV6.meta.direct, 1)
assert.equal(pnpmV6.meta.transitive, 1)
assert.equal(pnpmV6.vulnerable.length, 0)
assert.equal(pnpmV6.failed.length, 0)
assert.ok(pnpmV6.text.includes('直接 1 个 / 传递 1 个'), 'v6 也应正确统计直接/传递')
const badPnpmDir = join(tmpdir(), `vuln-pnpm-bad-${Date.now()}`)
await mkdir(badPnpmDir, { recursive: true })
await writeFile(join(badPnpmDir, 'pnpm-lock.yaml'), "lockfileVersion: '4.0'\n", 'utf8')
await assert.rejects(
  () => scanTool.execute({ path: join(badPnpmDir, 'pnpm-lock.yaml') }),
  /无法识别 pnpm lockfileVersion/,
)
await rm(badPnpmDir, { recursive: true, force: true })
console.log(
  '[26] pnpm-lock.yaml v9/v6 解析通过：6/2 依赖、peer 剥离、snapshots 不重复、本地/URL 分类、引入方反查',
)

// [27] yarn.lock v1 与 berry：不伪造直接/传递、workspace 本地包、git 跳过、resolutions 片段
const yarnV1 = await scanTool.execute({ path: newFixture('yarn-v1/yarn.lock') })
assertMatchesScanSchema(yarnV1)
assert.equal(yarnV1.kind, 'yarn-lock')
assert.equal(yarnV1.scanned, 3)
assert.equal(yarnV1.meta.lockLabel, 'yarn.lock v1')
assert.equal(yarnV1.meta.direct, null, 'yarn.lock 无法区分直接/传递，不得伪造直接依赖数量')
assert.equal(yarnV1.meta.transitive, 3)
assert.equal(yarnV1.meta.local, 1)
assert.ok(yarnV1.meta.localDeps.some((item) => item.startsWith('my-local')))
assert.equal(yarnV1.skipped.length, 1)
assert.ok(yarnV1.skipped[0].startsWith('git-pkg') && yarnV1.skipped[0].includes('非 registry'))
assert.ok(yarnV1.vulnerable.some((item) => item.package === 'lodash' && item.version === '4.17.20'))
assert.ok(yarnV1.vulnerable.some((item) => item.package === 'zod' && item.version === '3.25.76'))
assert.ok(
  !yarnV1.vulnerable.some((item) => item.package === 'left-pad') && !yarnV1.failed.some((item) => item.startsWith('left-pad@')),
  '干净版本应被扫描且不命中',
)
assert.ok(yarnV1.text.includes('yarn.lock v1') && yarnV1.text.includes('含传递依赖'))
const yarnLodash = yarnV1.vulnerable.find((item) => item.package === 'lodash')
assert.ok(yarnLodash.parents.includes('zod'), '应从 dependencies 块反查 lodash 的引入方')
assert.ok(yarnLodash.commands.some((cmd) => cmd.startsWith('yarn up lodash@')), '应给出 yarn up 命令')
assert.ok(yarnLodash.overrideTemplate.includes('"resolutions"'), '应给出 resolutions 片段')

const yarnBerry = await scanTool.execute({ path: newFixture('yarn-berry/yarn.lock') })
assertMatchesScanSchema(yarnBerry)
assert.equal(yarnBerry.kind, 'yarn-lock')
assert.equal(yarnBerry.scanned, 3)
assert.equal(yarnBerry.meta.lockLabel, 'yarn.lock berry')
assert.equal(yarnBerry.meta.direct, null)
assert.equal(yarnBerry.meta.transitive, 3)
assert.equal(yarnBerry.meta.local, 1)
assert.ok(yarnBerry.meta.localDeps.some((item) => item.startsWith('workspace-app')))
assert.equal(yarnBerry.skipped.length, 0)
assert.ok(yarnBerry.vulnerable.some((item) => item.package === 'lodash'))
assert.ok(yarnBerry.vulnerable.some((item) => item.package === 'zod'))
assert.ok(
  !yarnBerry.vulnerable.some((item) => item.package === '@scope/clean') &&
    !yarnBerry.failed.some((item) => item.startsWith('@scope/clean@')),
  '干净版本应被扫描且不命中',
)
assert.ok(yarnBerry.text.includes('yarn.lock berry'))
const berryLodash = yarnBerry.vulnerable.find((item) => item.package === 'lodash')
assert.ok(berryLodash.parents.includes('zod'), 'berry 依赖块也应反查引入方')
assert.ok(berryLodash.commands.some((cmd) => cmd.startsWith('yarn up lodash@')))
console.log('[27] yarn.lock v1 与 berry 解析通过：direct 不伪造（null）、workspace 本地包、git 跳过、resolutions 片段')

// [28] Cargo.lock 与 go.mod：同名多版本、// indirect 直接/传递、replace 忽略、只读命令
const cargoScan = await scanTool.execute({ path: newFixture('cargo/Cargo.lock') })
assertMatchesScanSchema(cargoScan)
assert.equal(cargoScan.kind, 'cargo-lock')
assert.equal(cargoScan.scanned, 3)
assert.equal(cargoScan.meta.lockLabel, 'Cargo.lock')
assert.equal(cargoScan.meta.direct, null)
assert.equal(cargoScan.meta.local, 1)
assert.ok(cargoScan.meta.localDeps.some((item) => item.startsWith('local-crate')))
assert.equal(cargoScan.skipped.length, 1)
assert.ok(cargoScan.skipped[0].startsWith('git-crate') && cargoScan.skipped[0].includes('非 registry'))
assert.ok(cargoScan.vulnerable.some((item) => item.package === 'time' && item.version === '0.1.44'), '同名多版本都应保留')
assert.ok(cargoScan.vulnerable.some((item) => item.package === 'time' && item.version === '0.3.36'))
assert.ok(
  cargoScan.vulnerable
    .find((item) => item.package === 'time' && item.version === '0.1.44')
    .vulns.some((vuln) => vuln.id === 'GHSA-wcg3-cvx6-7396'),
)
assert.ok(
  !cargoScan.vulnerable.some((item) => item.package === 'cfg-if') &&
    !cargoScan.failed.some((item) => item.startsWith('cfg-if@')),
  '干净版本应被扫描且不命中',
)
const cargoTime = cargoScan.vulnerable.find((item) => item.package === 'time')
assert.ok(cargoTime.commands.some((cmd) => cmd.startsWith('cargo update -p time')), '应给出 cargo update 命令')
assert.equal(cargoTime.overrideTemplate, '', 'Cargo 不生成覆盖片段')
assert.equal(cargoTime.parents.length, 0, '无父信息时返回空数组')

const goScan = await scanTool.execute({ path: newFixture('go/go.mod') })
assertMatchesScanSchema(goScan)
assert.equal(goScan.kind, 'go-mod')
assert.equal(goScan.scanned, 3)
assert.equal(goScan.meta.lockLabel, 'go.mod')
assert.equal(goScan.meta.direct, 1, '仅 gin 为直接依赖，uuid 与 testify 为 // indirect')
assert.equal(goScan.meta.transitive, 2)
const gin = goScan.vulnerable.find((item) => item.package === 'github.com/gin-gonic/gin')
assert.ok(gin && gin.version === 'v1.9.0', 'Go 版本保留 v 前缀')
assert.ok(gin.vulns.some((vuln) => vuln.id === 'GHSA-2c4m-59x9-fr2g'))
assert.equal(gin.parents.length, 0)
assert.ok(gin.commands.some((cmd) => cmd.startsWith('go get github.com/gin-gonic/gin@v')), '应给出 go get 命令')
assert.ok(!goScan.vulnerable.some((item) => item.package.includes('gin-fork')), 'replace 段应被忽略')
assert.ok(
  !goScan.vulnerable.some((item) => item.package === 'github.com/google/uuid' || item.package === 'github.com/stretchr/testify'),
  '干净版本应被扫描且不命中',
)
assert.equal(goScan.failed.length, 0)
console.log('[28] Cargo.lock 与 go.mod 解析通过：同名多版本、// indirect 直接/传递、replace 忽略、只读命令')

// [29] lockfile 只读增强（报告段落）与 vuln_fix 对所有 lockfile 一律拒绝且不改盘
const pnpmMd = buildMarkdown({ ...pnpmV9, clean: [] })
assert.ok(pnpmMd.includes('pnpm-lock v9'), '报告应标注 pnpm-lock v9')
assert.ok(pnpmMd.includes('引入方（反查自 lockfile）'), '报告应列出命中项引入方')
assert.ok(pnpmMd.includes('建议命令：') && pnpmMd.includes('pnpm update zod@'), '报告应列出建议命令')
assert.ok(pnpmMd.includes('依赖覆盖片段'), '报告应列出依赖覆盖片段')
assert.ok(pnpmMd.includes('## 本地 / 工作区包（未查询 OSV）'), '报告应列出本地包')
assert.ok(!pnpmMd.includes('若存在 package-lock.json / pnpm-lock.yaml / yarn.lock，请优先扫描 lockfile'), 'lockfile 报告不应再出现「请优先扫描 lockfile」的旧文案')
const npmLockMd = buildMarkdown({ ...lockScan, clean: [] })
assert.ok(npmLockMd.includes('lockfile v3'))
assert.ok(npmLockMd.includes('引入方（反查自 lockfile）'), 'npm lockfile 命中项也应给出引入方')
assert.ok(!npmLockMd.includes('请优先扫描 lockfile'))
const qsItem = lockScan.vulnerable.find((item) => item.package === 'qs')
assert.ok(qsItem.parents.includes('express'), 'qs 的引入方应包含 express')
assert.ok(
  qsItem.commands.includes('npm audit fix') && qsItem.commands.some((cmd) => cmd.startsWith('npm install qs@')),
  'npm lockfile 命中项应给出 npm 升级与 audit 命令',
)
assert.ok(qsItem.overrideTemplate.includes('"overrides"'))
const lockFixTargets = [
  [fixture('package-lock.json'), /npm install|npm audit fix/],
  [newFixture('pnpm-v9/pnpm-lock.yaml'), /pnpm update/],
  [newFixture('yarn-v1/yarn.lock'), /yarn up/],
  [newFixture('cargo/Cargo.lock'), /cargo update/],
  [newFixture('go/go.mod'), /go get/],
]
for (const [target, hint] of lockFixTargets) {
  const before = await stat(target)
  let message = ''
  try {
    await fixTool.execute({ path: target, apply: true })
  } catch (error) {
    message = error?.message ?? String(error)
  }
  assert.match(message, /不能直接修改 lockfile/, `vuln_fix 应拒绝对 ${basenameOf(target)} 的改写`)
  assert.match(message, hint, `拒绝文案应给出 ${basenameOf(target)} 对应的包管理器命令`)
  const after = await stat(target)
  assert.equal(after.mtimeMs, before.mtimeMs, `拒绝修复时不得改动 ${basenameOf(target)}`)
}
console.log('[29] lockfile 只读增强与 vuln_fix 边界通过：引入方/命令/覆盖片段，5 种 lockfile 一律拒绝且 mtime 不变')

// [30] 截断优先保留直接依赖；Go / crates.io 去重大小写敏感、npm 不敏感
const fakeDeps = []
for (let i = 0; i < 12; i += 1) {
  fakeDeps.push({ ecosystem: 'npm', package: `z-pkg-${String(i).padStart(2, '0')}`, version: '1.0.0', direct: false })
}
fakeDeps.push({ ecosystem: 'npm', package: 'z-direct', version: '1.0.0', direct: true })
fakeDeps.push({ ecosystem: 'npm', package: 'a-direct', version: '1.0.0', direct: true })
const kept = truncateDeps(fakeDeps, 3)
assert.equal(kept.length, 3)
assert.deepEqual(kept.slice(0, 2).map((dep) => dep.package).sort(), ['a-direct', 'z-direct'], '直接依赖必须优先保留')
assert.equal(kept[2].package, 'z-pkg-00', '剩余名额按包名排序')
const caseDir = join(tmpdir(), `vuln-case-selftest-${Date.now()}`)
await mkdir(caseDir, { recursive: true })
await writeFile(
  join(caseDir, 'go.mod'),
  'module example.com/case\n\ngo 1.21\n\nrequire (\n\tgithub.com/Example/Mod v1.0.0\n\tgithub.com/example/mod v1.0.0 // indirect\n)\n',
  'utf8',
)
const caseGo = await runScan(join(caseDir, 'go.mod'))
assert.equal(caseGo.scanned, 2, 'Go 模块路径大小写不同应保留为两条')
assert.equal(caseGo.meta.direct, 1)
await writeFile(
  join(caseDir, 'package.json'),
  JSON.stringify({ name: 'case', version: '1.0.0', dependencies: { 'Left-Pad': '1.3.0', 'left-pad': '1.3.0' } }),
  'utf8',
)
const caseNpm = await runScan(join(caseDir, 'package.json'))
assert.equal(caseNpm.scanned, 1, 'npm 包名去重不区分大小写')
await rm(caseDir, { recursive: true, force: true })
console.log('[30] 扫描上限排序与大小写去重通过：直接依赖优先保留，Go 保留大小写、npm 不区分')

// [31] TLS 旧协议三态探测：锁定版本 + SECLEVEL=0 区分 enabled / refused / not-probeable，修复仅旧 TLS 服务被误判成 tcp
const tlsKey = await readFile(newFixture('legacy-tls/tls-key.pem'))
const tlsCert = await readFile(newFixture('legacy-tls/tls-cert.pem'))
const legacyTlsServer = tls.createServer(
  { key: tlsKey, cert: tlsCert, minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'ALL@SECLEVEL=0' },
  (sock) => sock.end('ok'),
)
await new Promise((resolvePromise) => legacyTlsServer.listen(0, '127.0.0.1', resolvePromise))
const legacyTlsPort = legacyTlsServer.address().port
const modernTlsServer = tls.createServer({ key: tlsKey, cert: tlsCert, minVersion: 'TLSv1.2' }, (sock) => sock.end('ok'))
await new Promise((resolvePromise) => modernTlsServer.listen(0, '127.0.0.1', resolvePromise))
const modernTlsPort = modernTlsServer.address().port
const tlsOnlyServer = tls.createServer(
  { key: tlsKey, cert: tlsCert, minVersion: 'TLSv1', maxVersion: 'TLSv1', ciphers: 'ALL@SECLEVEL=0' },
  (sock) => sock.end('ok'),
)
await new Promise((resolvePromise) => tlsOnlyServer.listen(0, '127.0.0.1', resolvePromise))
const tlsOnlyPort = tlsOnlyServer.address().port
const scope31 = await writeAssetScope('scope-tls-probe.json', {
  authorizationRef: 'SELFTEST-REF-031',
  assets: [{ target: '127.0.0.1', name: 'TLS三态自测', ports: [legacyTlsPort, modernTlsPort, tlsOnlyPort] }],
})
const scan31 = await assetTool.execute({ path: scope31, confirm: 'SELFTEST-REF-031', history: false })
assert.deepEqual(Object.keys(scan31).sort(), ASSET_KEYS)
assert.equal(scan31.openPorts, 3)
const legacyEntry = scan31.results[0].ports.find((item) => item.port === legacyTlsPort)
const modernEntry = scan31.results[0].ports.find((item) => item.port === modernTlsPort)
const onlyEntry = scan31.results[0].ports.find((item) => item.port === tlsOnlyPort)
assert.ok(legacyEntry && modernEntry && onlyEntry)
assert.equal(legacyEntry.tlsOnly, 'legacy', '只支持 TLS 1.0/1.1 的端口应识别为 legacy TLS，而不是退化成 tcp')
assert.equal(legacyEntry.protocol, 'https')
assert.equal(legacyEntry.tlsProbe.tls10, 'enabled')
assert.equal(legacyEntry.tlsProbe.tls11, 'enabled')
assert.equal(legacyEntry.tlsProbe.ssl3, 'not-probeable', 'SSLv3 必须如实标 not-probeable')
assert.equal(legacyEntry.tlsProbe.ssl2, 'not-probeable')
const legacyRisks = scan31.risks.filter((risk) => risk.category === 'tls' && risk.port === legacyTlsPort)
assert.equal(legacyRisks.length, 2, '旧协议服务器应产出 2 条 TLS 风险（协商到的旧协议 + 另一旧版本仍启用）')
assert.ok(legacyRisks.every((risk) => risk.level === 'high'))
assert.equal(modernEntry.tlsProbe.tls10, 'refused', '现代服务器应明确拒绝 TLS 1.0（正面证据）')
assert.equal(modernEntry.tlsProbe.tls11, 'refused')
assert.equal(modernEntry.tlsProbe.tls13, 'enabled')
assert.equal(modernEntry.tlsProbe.ssl3, 'not-probeable')
assert.equal(
  scan31.risks.filter((risk) => risk.category === 'tls' && risk.port === modernTlsPort).length,
  0,
  '现代服务器不应产出 TLS 旧协议风险',
)
assert.equal(onlyEntry.tlsOnly, 'legacy')
assert.notEqual(onlyEntry.protocol, 'tcp', '仅 TLS 1.0 的服务器不得退化成 tcp')
assert.equal(onlyEntry.tlsProbe.tls10, 'enabled')
assert.ok(
  ['refused', 'indeterminate', 'not-probeable'].includes(onlyEntry.tlsProbe.tls11),
  '仅 TLS 1.0 的服务器不得把 TLS 1.1 标为 enabled（OpenSSL 客户端侧报 ERR_SSL_UNSUPPORTED_PROTOCOL 时如实标 indeterminate）',
)
// 错误分类：ERR_SSL_NO_PROTOCOLS_AVAILABLE 是客户端未提供协议 → not-probeable，绝不能归类成 refused
assert.equal(classifyTlsProbeError({ code: 'ERR_SSL_NO_PROTOCOLS_AVAILABLE' }), 'not-probeable')
assert.equal(classifyTlsProbeError({ code: 'ERR_TLS_INVALID_PROTOCOL_VERSION' }), 'not-probeable')
assert.equal(classifyTlsProbeError({ code: 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION' }), 'refused')
assert.equal(classifyTlsProbeError(new Error('read ECONNRESET')), 'indeterminate')
const offProbe = await probeTlsVersions('127.0.0.1', modernTlsPort, '', { negotiated: 'TLSv1.2', enabled: false })
assert.equal(offProbe.tls10, 'not-probeable')
assert.equal(offProbe.tls11, 'not-probeable')
assert.ok(offProbe.reason.includes('legacyTlsProbe=false'))
for (const srv of [legacyTlsServer, modernTlsServer, tlsOnlyServer]) {
  srv.close()
  srv.closeAllConnections?.()
}
console.log('[31] TLS 旧协议三态探测通过：enabled/refused/not-probeable、仅旧 TLS 标记 legacy、NO_PROTOCOLS 归类 not-probeable')

// [32] 本机监听面归属：归一化/广端口优先级、本机二进制归属、回环降级、全网卡敏感端口上调、降级路径与 OS EOL
const fixtureListeners = JSON.parse(await readFile(newFixture('local-listeners.json'), 'utf8'))
const listenerSummary = summarizeLocalListeners(fixtureListeners)
assert.deepEqual(listenerSummary.totals, { listeners: 77, all: 32, loopback: 43, specific: 2 })
const barRemote = listenerSummary.byPort.get(16900)
assert.equal(barRemote.processName, 'BarRemoteSrv')
assert.equal(barRemote.bind, 'all')
assert.equal(barRemote.fileVersion, '2018,07,17,1')
assert.equal(barRemote.service, 'BarRemote2')
const barRemoteFp = parseLocalFingerprint(barRemote)
assert.ok(barRemoteFp, '16900 应有本机二进制归属')
assert.equal(barRemoteFp.kind, 'no-intel-source', '专有商业软件应归入无公开情报源')
assert.ok(barRemoteFp.label.includes('BarRemoteSrv') && barRemoteFp.label.includes('BarRemote'))
assert.ok(barRemoteFp.label.includes('2018.07.17.1'), '逗号版本号应归一为点分')
assert.equal(normalizeFileVersion('2017,09,25,3'), '2017.09.25.3')
assert.equal(normalizeFileVersion('10.0.19041.1 (WinBuild.160101.0800)'), '10.0.19041.1')
const barMonitorFp = parseLocalFingerprint(listenerSummary.byPort.get(1058))
assert.equal(barMonitorFp.kind, 'no-intel-source')
assert.ok(barMonitorFp.label.includes('2017.09.25.3'))
assert.ok(/^\d+(\.\d+)+$/.test(normalizeFileVersion('2017,09,25,3')), '归一后的版本号应为点分数字，可进入版本比较')
// 回环端口不再冒充暴露面：普通回环端口与敏感回环端口都降为 info 且注明非网络暴露面
const loopbackPlain = collectPortRisks(
  { name: '本机', address: '127.0.0.1', isPublic: false },
  { port: 5764, protocol: 'tcp', httpStatus: 0, httpServer: '', banner: '', missingSecurityHeaders: [], bind: 'loopback', processName: 'DeepSeek Harness', service: '' },
)
assert.equal(loopbackPlain.length, 1)
assert.equal(loopbackPlain[0].level, 'info')
assert.ok(loopbackPlain[0].detail.includes('非网络暴露面'))
const loopbackSensitive = collectPortRisks(
  { name: '本机', address: '127.0.0.1', isPublic: false },
  { port: 3306, protocol: 'tcp', httpStatus: 0, httpServer: '', banner: '', missingSecurityHeaders: [], bind: 'loopback', processName: 'mysqld', service: '' },
)
assert.equal(loopbackSensitive[0].level, 'info')
assert.ok(loopbackSensitive[0].detail.includes('非网络暴露面'))
// 全网卡敏感端口（内网）上调为高，并附进程名与路径（exePath 存在时才写）
const allSensitive = collectPortRisks(
  { name: '本机', address: '10.0.0.5', isPublic: false },
  { port: 3306, protocol: 'tcp', httpStatus: 0, httpServer: '', banner: '', missingSecurityHeaders: [], bind: 'all', processName: 'mysqld', service: 'MySQL80', exePath: 'C:/mysql/bin/mysqld.exe' },
)
assert.equal(allSensitive[0].level, 'high')
assert.ok(allSensitive[0].title.includes('mysqld') && allSensitive[0].detail.includes('mysqld'))
assert.ok(allSensitive[0].detail.includes('C:/mysql/bin/mysqld.exe'))
// 端到端：文件模式监听面归属 + 清单外监听覆盖风险 + 本机 OS EOL
const localScopeDir = join(assetDir, 'local-surface-032')
await mkdir(localScopeDir, { recursive: true })
const localServer = http.createServer((req, res) => {
  res.writeHead(200, { Server: 'local-selftest/1.0' })
  res.end('ok')
})
await new Promise((resolvePromise) => localServer.listen(0, '127.0.0.1', resolvePromise))
const localOpenPort = localServer.address().port
const localListenersPath = join(localScopeDir, 'listeners.json')
await writeFile(
  localListenersPath,
  JSON.stringify({
    os: { family: 'windows', name: 'Windows 10 专业版', version: '10.0.19045', build: '19045', displayVersion: '22H2' },
    listeners: [
      { port: localOpenPort, address: '127.0.0.1', bind: 'loopback', processName: 'selftest-node', service: '', exePath: 'C:/Users/secret/selftest.exe', fileVersion: '', product: '', company: '' },
      { port: 16900, address: '0.0.0.0', bind: 'all', processName: 'BarRemoteSrv', service: 'BarRemote2', exePath: 'C:/Program/NBMS/BarRemoteSrv.exe', fileVersion: '2018,07,17,1', product: 'BarRemote', company: '' },
    ],
  }),
  'utf8',
)
const scope32 = join(localScopeDir, 'scope.json')
await writeFile(
  scope32,
  JSON.stringify({
    ...assetScopeBase,
    authorizationRef: 'SELFTEST-REF-032',
    allowLocalSurface: true,
    assets: [{ target: '127.0.0.1', name: '本机自测', ports: [localOpenPort], localListenersPath }],
  }),
  'utf8',
)
const localMdPath = join(localScopeDir, 'report.md')
const scan32 = await assetTool.execute({ path: scope32, confirm: 'SELFTEST-REF-032', output: localMdPath, history: false })
assert.deepEqual(Object.keys(scan32).sort(), ASSET_KEYS)
assert.equal(scan32.localSurface.requested, true)
assert.equal(scan32.localSurface.available, true)
assert.equal(scan32.localSurface.source, 'file')
assert.deepEqual(scan32.localSurface.totals, { listeners: 2, all: 1, loopback: 1, specific: 0 })
assert.deepEqual(scan32.localSurface.gaps.map((gap) => gap.port), [16900])
const localEntry = scan32.results[0].ports[0]
assert.equal(localEntry.bind, 'loopback')
assert.equal(localEntry.processName, 'selftest-node')
assert.equal(localEntry.exePath, undefined, 'includePaths 未开启时结果不应包含 exePath')
const coverageRiskItem = scan32.risks.find((risk) => risk.category === 'coverage')
assert.ok(coverageRiskItem, '清单外监听应产出覆盖风险')
assert.equal(coverageRiskItem.level, 'medium')
assert.ok(
  coverageRiskItem.title.includes('监听面大于授权清单') &&
    coverageRiskItem.title.includes('实际 1 个') &&
    coverageRiskItem.title.includes('清单覆盖 0 个'),
  '覆盖风险标题应显示实际与清单覆盖数量',
)
assert.ok(coverageRiskItem.detail.includes('16900') && coverageRiskItem.detail.includes('BarRemoteSrv'))
assert.ok(
  scan32.risks.some((risk) => risk.level === 'info' && risk.category === 'port' && risk.detail.includes('非网络暴露面')),
  '回环端口应作为提示而非暴露面',
)
const osEol = scan32.eolChecks.find((check) => check.os === true)
assert.ok(osEol, '应产出本机操作系统 EOL 核对')
assert.equal(osEol.slug, 'windows')
assert.equal(osEol.cycle, '10-22h2')
assert.equal(osEol.eolDate, '2025-10-14')
assert.equal(osEol.status, 'eol')
assert.equal(osEol.extendedSupport, '2028-10-10')
const osRisk = scan32.risks.find((risk) => risk.category === 'eol' && risk.level === 'high' && risk.title.includes('本机操作系统'))
assert.ok(osRisk, '本机 OS 已 EOL 应报高风险')
assert.ok(osRisk.detail.includes('2028-10-10'), 'OS EOL 说明应包含 ESU 扩展支持日期')
const localMd = await readFile(localMdPath, 'utf8')
assert.ok(localMd.includes('## 本机监听面归属'))
assert.ok(localMd.includes('监听面大于授权清单'))
assert.ok(!localMd.includes('C:/Users/secret/selftest.exe'), 'includePaths 未开启时报告不应写入 exePath')
assert.ok(!localMd.includes('BarRemoteSrv.exe'))
const scan32Paths = await assetTool.execute({ path: scope32, confirm: 'SELFTEST-REF-032', history: false, includePaths: true })
assert.equal(scan32Paths.results[0].ports[0].exePath, 'C:/Users/secret/selftest.exe', 'includePaths=true 时才带出 exePath')
// 隐私边界：即使 includePaths=true，Webhook 载荷也绝不能出现 exePath / 用户名路径
const privacyHits = []
const privacyHook = http.createServer((req, res) => {
  const chunks = []
  req.on('data', (chunk) => chunks.push(chunk))
  req.on('end', () => {
    privacyHits.push(Buffer.concat(chunks).toString('utf8'))
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"errcode":0}')
  })
})
await new Promise((resolvePromise) => privacyHook.listen(0, '127.0.0.1', resolvePromise))
const privacyHookUrl = `http://127.0.0.1:${privacyHook.address().port}/hook`
const scan32Hook = await assetTool.execute({
  path: scope32,
  confirm: 'SELFTEST-REF-032',
  history: false,
  includePaths: true,
  webhook: privacyHookUrl,
  webhookType: 'generic',
  webhookAlways: true,
})
assert.equal(scan32Hook.notification.sent, true, 'Webhook 应发送成功')
assert.equal(privacyHits.length, 1)
const privacyPayload = privacyHits[0]
assert.ok(privacyPayload.length > 0)
assert.ok(!privacyPayload.includes('selftest.exe'), 'Webhook 载荷不得包含 exePath（selftest.exe）')
assert.ok(!privacyPayload.includes('BarRemoteSrv.exe'), 'Webhook 载荷不得包含 exePath（BarRemoteSrv.exe）')
assert.ok(!privacyPayload.includes('C:/Users/secret'), 'Webhook 载荷不得包含用户目录路径')
assert.ok(!privacyPayload.includes('C:/Program/NBMS'), 'Webhook 载荷不得包含本机安装路径')
assert.ok(!JSON.stringify(scan32Hook.notification).includes('.exe'), 'notification.reasons 也不得包含 exePath')
privacyHook.close()
privacyHook.closeAllConnections?.()
// 降级路径：localListenersPath 不存在 → available=false、reason 非空、不抛错、报告提示未采集本机监听面
const scopeBad = join(localScopeDir, 'scope-bad-listeners.json')
await writeFile(
  scopeBad,
  JSON.stringify({
    ...assetScopeBase,
    authorizationRef: 'SELFTEST-REF-032B',
    assets: [
      {
        target: '127.0.0.1',
        name: '本机降级自测',
        ports: [localOpenPort],
        localSurface: true,
        localListenersPath: join(localScopeDir, 'missing-listeners.json'),
      },
    ],
  }),
  'utf8',
)
const badMdPath = join(localScopeDir, 'report-bad.md')
const scanBad = await assetTool.execute({ path: scopeBad, confirm: 'SELFTEST-REF-032B', output: badMdPath, history: false })
assert.equal(scanBad.localSurface.requested, true)
assert.equal(scanBad.localSurface.available, false)
assert.ok(scanBad.localSurface.reason.length > 0, '采集失败时 reason 不能为空')
assert.equal(scanBad.openPorts, 1, '监听面采集失败不应中断扫描主流程')
const badMd = await readFile(badMdPath, 'utf8')
assert.ok(badMd.includes('未采集本机监听面'), '报告应提示未采集本机监听面')
const dry32 = await assetTool.execute({ path: scope32 })
assert.equal(dry32.localSurface.requested, true)
assert.equal(dry32.localSurface.available, false)
assert.equal(dry32.executedChecks, 0)
localServer.close()
localServer.closeAllConnections?.()
console.log(
  '[32] 本机监听面归属与 OS EOL 通过：77/32/43/2、16900 BarRemoteSrv、回环降级、覆盖风险、降级路径、Windows 10 22H2 已 EOL',
)

// [33] 指纹归属多信源 + deepProbe 只读版本查询 + 未覆盖原因分类
const fpServer = http.createServer((req, res) => {
  res.writeHead(200, {
    Server: 'nginx/1.18.0',
    'X-Powered-By': 'Express: 4.18.2',
    'X-Runtime': 'Rails/7.1.3',
    'X-Generator': 'WordPress 6.4.2',
  })
  res.end('ok')
})
await new Promise((resolvePromise) => fpServer.listen(0, '127.0.0.1', resolvePromise))
const fpPort = fpServer.address().port
const redisFakeSockets = new Set()
const redisFake = net.createServer((socket) => {
  redisFakeSockets.add(socket)
  socket.on('close', () => redisFakeSockets.delete(socket))
  socket.on('error', () => {})
  socket.on('data', (chunk) => {
    const text = chunk.toString('utf8')
    if (/INFO/i.test(text)) socket.end('# Server\r\nredis_version:4.0.14\r\n')
    else socket.end("-ERR unknown command 'HEAD'\r\n")
  })
})
await new Promise((resolvePromise) => redisFake.listen(0, '127.0.0.1', resolvePromise))
const redisFakePort = redisFake.address().port
const scope33 = await writeAssetScope('scope-channels.json', {
  authorizationRef: 'SELFTEST-REF-033',
  assets: [{ target: '127.0.0.1', name: '指纹通道自测', ports: [fpPort, redisFakePort] }],
})
const scan33 = await assetTool.execute({ path: scope33, confirm: 'SELFTEST-REF-033', history: false, deepProbe: true })
assert.deepEqual(Object.keys(scan33).sort(), ASSET_KEYS)
assert.equal(scan33.openPorts, 2)
const expressCheck = scan33.fingerprintChecks.find((check) => check.product === 'Express')
assert.ok(expressCheck, 'X-Powered-By: Express: 4.18.2 应识别为 Express')
assert.equal(expressCheck.ecosystem, 'npm')
assert.equal(expressCheck.package, 'express')
assert.equal(expressCheck.version, '4.18.2')
assert.ok(expressCheck.vulnCount > 0, 'express@4.18.2 应命中 OSV 漏洞')
assert.equal(expressCheck.attributionSource, 'httpServer')
const railsCheck = scan33.fingerprintChecks.find((check) => check.package === 'railties')
assert.ok(railsCheck, 'X-Runtime: Rails/7.1.3 应识别为 Rails 并映射 railties')
assert.equal(railsCheck.ecosystem, 'RubyGems')
assert.equal(railsCheck.version, '7.1.3')
assert.equal(railsCheck.attributionSource, 'xRuntime')
assert.ok(
  scan33.fingerprintUnmapped.some((item) => item.includes('nginx 1.18.0') && item.includes('[no-osv-ecosystem]')),
  'nginx 应带 no-osv-ecosystem 分类',
)
assert.ok(
  scan33.fingerprintUnmapped.some((item) => item.includes('WordPress') && item.includes('[no-osv-ecosystem]')),
  'X-Generator WordPress 应带 no-osv-ecosystem 分类',
)
assert.ok(
  !scan33.fingerprintUnmapped.some((item) => item.includes('Express（响应头不含版本）')),
  '已带版本识别为 Express 的端口不应再报“Express 响应头不含版本”',
)
assert.ok(scan33.eolChecks.some((check) => check.slug === 'wordpress' && check.version === '6.4.2'), 'X-Generator WordPress 应进入 EOL')
assert.ok(scan33.eolChecks.some((check) => check.slug === 'rails' && check.version === '7.1.3'), 'X-Runtime Rails 应进入 EOL')
// deepProbe：假 Redis 返回 redis_version:4.0.14 → 进入指纹链与 EOL
const redisEntry = scan33.results[0].ports.find((item) => item.port === redisFakePort)
assert.equal(redisEntry.probeVersion, 'Redis 4.0.14')
assert.ok(
  scan33.deepProbes.some((item) => item.includes('Redis INFO server') && item.includes('Redis 4.0.14')),
  'deepProbes 应记录实际发出的只读版本查询',
)
const redisEol = scan33.eolChecks.find((check) => check.slug === 'redis')
assert.ok(redisEol, 'Redis 4.0.14 应进入 EOL 核对')
assert.equal(redisEol.version, '4.0.14')
assert.equal(redisEol.product, 'Redis')
assert.ok(scan33.risks.some((risk) => risk.category === 'service' && risk.port === redisFakePort && risk.level === 'high'))
// deepProbe 默认关闭时不应发送协议版本查询
const scan33off = await assetTool.execute({ path: scope33, confirm: 'SELFTEST-REF-033', history: false })
assert.equal(scan33off.results[0].ports.find((item) => item.port === redisFakePort).probeVersion, undefined)
assert.equal(scan33off.deepProbes.length, 0)
assert.ok(scan33off.fingerprintChecks.some((check) => check.package === 'express'), '多信源提取不依赖 deepProbe')
assert.equal(scan33off.results[0].ports.find((item) => item.port === fpPort).tlsProbe, undefined, '非 TLS 端口不应带 tlsProbe')
fpServer.close()
fpServer.closeAllConnections?.()
for (const socket of redisFakeSockets) socket.destroy()
redisFake.close()
console.log('[33] 指纹归属多信源与 deepProbe 通过：Express/Rails/WordPress 多信源、原因分类、Redis INFO server → EOL')

// [34] EOL 规则白名单、matchEolCycle 语义回归与 OS 周期匹配
const verifiedSlugs = new Set(VERIFIED_EOL_SLUGS)
for (const rule of EOL_RULES) assert.ok(verifiedSlugs.has(rule.slug), `EOL_RULES 含未经校验的 slug：${rule.slug}`)
for (const badSlug of ['java', 'openjdk', 'apache-tomcat', 'iis', 'openssh', 'flask', 'nacos']) {
  assert.ok(!EOL_RULES.some((rule) => rule.slug === badSlug), `不应包含 404 slug：${badSlug}`)
}
assert.ok(EOL_RULES.length >= 30, 'EOL 规则应扩充到 30+ 产品')
const redisVersionRule = EOL_RULES.find((rule) => rule.slug === 'redis' && rule.re.test('redis_version:4.0.14'))
assert.ok(redisVersionRule, '应有可匹配 Redis INFO 输出的 EOL 规则')
assert.equal(redisVersionRule.re.exec('redis_version:4.0.14')[1], '4.0.14')
assert.equal(EOL_RULES.find((rule) => rule.slug === 'tomcat').re.exec('Apache Tomcat/9.0.65')[1], '9.0.65')
const fakeCycles = [
  { cycle: '1.18', eol: '2021-04-26', latest: '1.18.0' },
  { cycle: '1.20', eol: '2021-05-25', latest: '1.20.2' },
  { cycle: '1.1.1', eol: '2023-09-11', latest: '1.1.1w' },
]
assert.equal(matchEolCycle(fakeCycles, '1.18.0').cycle, '1.18', '最长数字前缀语义保持不变')
assert.equal(matchEolCycle(fakeCycles, '1.1.1k').cycle, '1.1.1')
assert.equal(matchEolCycle(fakeCycles, '24.0.7'), null)
const winCycles = [
  { cycle: '10-21h2', eol: '2023-06-13', latest: '10.0.19044', extendedSupport: '2026-06-13' },
  { cycle: '10-22h2', eol: '2025-10-14', latest: '10.0.19045', extendedSupport: '2028-10-10' },
]
const winHit = matchOsEolCycle('windows', winCycles, {
  family: 'windows',
  name: 'Windows 10 专业版',
  version: '10.0.19045',
  build: '19045',
  displayVersion: '22H2',
})
assert.equal(winHit.cycle, '10-22h2')
assert.equal(winHit.eol, '2025-10-14')
assert.equal(winHit.extendedSupport, '2028-10-10')
assert.equal(
  matchOsEolCycle('windows', winCycles, { family: 'windows', version: '10.0.99999', build: '99999', displayVersion: '22H2' }).cycle,
  '10-22h2',
  'build 找不到时退回 DisplayVersion',
)
assert.equal(
  matchOsEolCycle('windows', winCycles, { family: 'windows', version: '10.0.99999', build: '99999', displayVersion: '99H9' }),
  null,
  '两条都失败应返回 null，不猜测',
)
assert.equal(matchOsEolCycle('ubuntu', [{ cycle: '22.04', eol: '2027-04-01' }], { family: 'linux', id: 'ubuntu', version: '22.04' }).cycle, '22.04')
console.log('[34] EOL 白名单与 OS 周期匹配通过：EOL_RULES 全部 slug 已校验、matchEolCycle 语义不变、Windows 10 22H2 命中 10-22h2')

await new Promise((resolvePromise) => assetServer.close(resolvePromise))
await new Promise((resolvePromise) => assetServer2.close(resolvePromise))
await rm(assetDir, { recursive: true, force: true })
console.log('自检全部通过')
