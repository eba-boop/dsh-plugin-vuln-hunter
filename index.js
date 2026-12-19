/**
 * dsh-plugin-vuln-hunter
 * DeepSeek Harness 插件：按「开源组件 + 版本」查询 OSV 公开漏洞库，并结合 EPSS / CISA KEV 排出风险优先级。
 *
 * 设计要点：
 * - 不依赖任何 @deepseek-ai/* 运行时包，也不需要构建步骤，直接以 ESM 加载。
 * - 只调用公开数据源：OSV（https://api.osv.dev）、EPSS（https://api.first.org）、CISA KEV。
 * - 只做漏洞情报查询，不扫描任何目标、不验证利用。
 */

import { execFile, spawn } from 'node:child_process'
import { createHash, createHmac } from 'node:crypto'
import { lookup } from 'node:dns/promises'
import { existsSync } from 'node:fs'
import { copyFile, mkdir, readFile, readdir, readlink, unlink, writeFile } from 'node:fs/promises'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)

export const name = 'vuln-hunter'

/** 等待 dsh 的 tools 服务就绪后再注册工具。 */
export const inject = ['tools']

const OSV_QUERY_URL = 'https://api.osv.dev/v1/query'
const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch'
const OSV_VULN_URL = 'https://api.osv.dev/v1/vulns'
const OSV_BATCH_SIZE = 100
const DETAIL_CONCURRENCY = 6
const EPSS_URL = 'https://api.first.org/data/v1/epss'
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
const TIMEOUT_MS = 20000
const BATCH_TIMEOUT_MS = 30000
const KEV_TIMEOUT_MS = 30000
const KEV_TTL_MS = 24 * 60 * 60 * 1000
const EPSS_BATCH = 50
const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MODERATE: 2, LOW: 1, UNKNOWN: 0 }
const MAX_DEPS = 80
const MAX_LOCK_DEPS = 1500
const QUERY_CONCURRENCY = 4
const CVE_RE = /^CVE-\d{4}-\d+$/

const VULN_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    id: { type: 'string' },
    summary: { type: 'string' },
    aliases: { type: 'array', items: { type: 'string' } },
    cves: { type: 'array', items: { type: 'string' } },
    severity: { type: 'string' },
    score: { type: 'string' },
    epss: { type: 'string' },
    epssPercentile: { type: 'string' },
    inKev: { type: 'boolean' },
    fixed: { type: 'array', items: { type: 'string' } },
  },
  required: ['id', 'summary', 'aliases', 'cves', 'severity', 'score', 'epss', 'epssPercentile', 'inKev', 'fixed'],
}

function normalizeSeverity(vuln) {
  const raw = String(vuln?.database_specific?.severity ?? '').trim().toUpperCase()
  if (raw === 'MEDIUM') return 'MODERATE'
  if (raw in SEVERITY_RANK) return raw
  return 'UNKNOWN'
}

function normalizeScore(vuln) {
  const list = Array.isArray(vuln?.severity) ? vuln.severity : []
  const cvss = list.find((item) => typeof item?.score === 'string' && item.score.startsWith('CVSS')) ?? list[0]
  return typeof cvss?.score === 'string' ? cvss.score : ''
}

function cleanText(value, max = 180) {
  const oneLine = String(value ?? '').replace(/\s+/g, ' ').trim()
  return oneLine.length > max ? `${oneLine.slice(0, max - 1)}…` : oneLine
}

function collectFixed(vuln, pkgName) {
  const affected = Array.isArray(vuln?.affected) ? vuln.affected : []
  const matched = affected.filter((item) => String(item?.package?.name ?? '').toLowerCase() === pkgName.toLowerCase())
  const usable = matched.length > 0 ? matched : affected
  const fixed = new Set()
  for (const item of usable) {
    for (const range of Array.isArray(item?.ranges) ? item.ranges : []) {
      for (const event of Array.isArray(range?.events) ? range.events : []) {
        const isCommitHash = /^[0-9a-f]{40}$/i.test(event?.fixed ?? '')
        if (typeof event?.fixed === 'string' && event.fixed !== '0' && !isCommitHash && /^v?\d/.test(event.fixed)) {
          fixed.add(event.fixed)
        }
      }
    }
  }
  return [...fixed].sort((a, b) => a.localeCompare(b, 'en', { numeric: true }))
}

function extractCves(vuln) {
  const ids = [vuln?.id, ...(Array.isArray(vuln?.aliases) ? vuln.aliases : [])]
  const cves = new Set()
  for (const id of ids) {
    const text = String(id ?? '').trim().toUpperCase()
    if (CVE_RE.test(text)) cves.add(text)
  }
  return [...cves]
}

function normalizeVuln(vuln, pkgName) {
  return {
    id: String(vuln?.id ?? 'UNKNOWN'),
    summary: cleanText(vuln?.summary ?? vuln?.details ?? vuln?.id ?? '无摘要'),
    aliases: Array.isArray(vuln?.aliases) ? vuln.aliases.map(String) : [],
    cves: extractCves(vuln),
    severity: normalizeSeverity(vuln),
    score: normalizeScore(vuln),
    epss: '',
    epssPercentile: '',
    inKev: false,
    fixed: collectFixed(vuln, pkgName),
  }
}

// ---------- EPSS / KEV 富化 ----------

let kevCache = null
let kevStale = null

async function loadKevSet(outerSignal) {
  const now = Date.now()
  if (kevCache && now - kevCache.fetchedAt < KEV_TTL_MS) return kevCache.cves
  const cachePath = join(tmpdir(), 'dsh-plugin-vuln-hunter-kev.json')
  try {
    const raw = await readFile(cachePath, 'utf8')
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed?.cves) && typeof parsed?.fetchedAt === 'number') {
      const set = new Set(parsed.cves)
      if (now - parsed.fetchedAt < KEV_TTL_MS) {
        kevCache = { cves: set, fetchedAt: parsed.fetchedAt }
        return set
      }
      kevStale = set
    }
  } catch {
    // 无本地缓存，继续在线获取
  }
  try {
    const timeout = AbortSignal.timeout(KEV_TIMEOUT_MS)
    const signal = outerSignal ? AbortSignal.any([outerSignal, timeout]) : timeout
    const response = await fetch(KEV_URL, { signal })
    if (!response.ok) throw new Error(`KEV 返回 HTTP ${response.status}`)
    const data = await response.json()
    const cves = (Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [])
      .map((item) => String(item?.cveID ?? '').trim().toUpperCase())
      .filter((id) => CVE_RE.test(id))
    if (cves.length === 0) throw new Error('KEV 数据为空')
    const set = new Set(cves)
    kevCache = { cves: set, fetchedAt: now }
    writeFile(cachePath, JSON.stringify({ fetchedAt: now, cves }), 'utf8').catch(() => {})
    return set
  } catch {
    // 网络不可用时退回过期缓存；完全没有缓存则返回 null（标记为未知，不误判为“不在 KEV”）
    return kevStale
  }
}

async function loadEpssMap(cves, outerSignal) {
  const map = new Map()
  const unique = [...new Set(cves)].filter((id) => CVE_RE.test(id))
  for (let i = 0; i < unique.length; i += EPSS_BATCH) {
    const chunk = unique.slice(i, i + EPSS_BATCH)
    try {
      const timeout = AbortSignal.timeout(TIMEOUT_MS)
      const signal = outerSignal ? AbortSignal.any([outerSignal, timeout]) : timeout
      const response = await fetch(`${EPSS_URL}?cve=${encodeURIComponent(chunk.join(','))}`, { signal })
      if (!response.ok) continue
      const data = await response.json()
      for (const row of Array.isArray(data?.data) ? data.data : []) {
        const cve = String(row?.cve ?? '').trim().toUpperCase()
        const epss = Number.parseFloat(row?.epss)
        const percentile = Number.parseFloat(row?.percentile)
        if (!cve || !Number.isFinite(epss)) continue
        map.set(cve, {
          raw: epss,
          epss: epss.toFixed(3),
          percentile: Number.isFinite(percentile) ? percentile.toFixed(3) : '',
        })
      }
    } catch {
      // 单批失败不影响其余批次，缺失的条目保持空字符串
    }
  }
  return map
}

async function enrichVulns(vulns, outerSignal) {
  const cves = [...new Set(vulns.flatMap((vuln) => vuln.cves))]
  if (cves.length === 0) return
  const [kevSet, epssMap] = await Promise.all([loadKevSet(outerSignal), loadEpssMap(cves, outerSignal)])
  for (const vuln of vulns) {
    let best = null
    for (const cve of vuln.cves) {
      if (kevSet?.has(cve)) vuln.inKev = true
      const row = epssMap.get(cve)
      if (row && (!best || row.raw > best.raw)) best = row
    }
    if (best) {
      vuln.epss = best.epss
      vuln.epssPercentile = best.percentile
    }
  }
}

// ---------- 排序与文案 ----------

function epssValue(vuln) {
  const value = Number.parseFloat(vuln?.epss ?? '')
  return Number.isFinite(value) ? value : -1
}

function compareVulns(a, b) {
  return (
    Number(b.inKev) - Number(a.inKev) ||
    (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
    epssValue(b) - epssValue(a) ||
    a.id.localeCompare(b.id)
  )
}

function sortVulns(vulns) {
  return [...vulns].sort(compareVulns)
}

function vulnTag(vuln) {
  const parts = [vuln.severity]
  if (vuln.inKev) parts.push('KEV 已利用')
  if (vuln.epss) parts.push(`EPSS ${vuln.epss}`)
  if (vuln.fixed.length > 0) parts.push(`修复版本 ${vuln.fixed.join('/')}`)
  return parts.join('，')
}

function topEpss(vulns) {
  return vulns.reduce((max, vuln) => Math.max(max, epssValue(vuln)), -1)
}

function summarize(target, vulns) {
  const base = `${target.pkg}@${target.version}（${target.ecosystem}）`
  if (vulns.length === 0) {
    return `${base} 在 OSV 中未查到公开已知漏洞。注意：这只代表 OSV 暂无记录，不等于绝对安全。`
  }
  const counts = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0, UNKNOWN: 0 }
  for (const vuln of vulns) counts[vuln.severity] = (counts[vuln.severity] ?? 0) + 1
  const kevCount = vulns.filter((vuln) => vuln.inKev).length
  const epssTop = topEpss(vulns)
  const riskNote =
    (kevCount > 0 ? `其中 ${kevCount} 条已在 CISA KEV（确认被真实利用），应优先处理。` : '') +
    (epssTop >= 0 ? `最高 EPSS ${epssTop.toFixed(3)}（0~1，越高越可能被利用）。` : '')
  const top = vulns
    .slice(0, 5)
    .map((vuln) => `${vuln.id}（${vulnTag(vuln)}）`)
    .join('；')
  const unknown = counts.UNKNOWN > 0 ? ` / 未知 ${counts.UNKNOWN}` : ''
  return `${base} 命中 ${vulns.length} 条公开已知漏洞：CRITICAL ${counts.CRITICAL} / HIGH ${counts.HIGH} / MODERATE ${counts.MODERATE} / LOW ${counts.LOW}${unknown}。${riskNote}排序依据 KEV > 严重度 > EPSS，前 ${Math.min(5, vulns.length)} 条：${top}。`
}

async function queryOsvVulns(ecosystem, pkg, version, outerSignal) {
  const timeout = AbortSignal.timeout(TIMEOUT_MS)
  const signal = outerSignal ? AbortSignal.any([outerSignal, timeout]) : timeout
  const response = await fetch(OSV_QUERY_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ package: { ecosystem, name: pkg }, version }),
    signal,
  })
  if (!response.ok) {
    throw new Error(`OSV 接口返回 HTTP ${response.status}`)
  }
  const data = await response.json()
  return (Array.isArray(data?.vulns) ? data.vulns : []).map((vuln) => normalizeVuln(vuln, pkg))
}

const vulnDetailCache = new Map()

/** 批量接口只返回 {id, modified} 摘要，需要按 id 拉取完整记录（带进程内缓存）。 */
async function fetchVulnDetail(id, outerSignal) {
  if (vulnDetailCache.has(id)) return vulnDetailCache.get(id)
  const timeout = AbortSignal.timeout(TIMEOUT_MS)
  const signal = outerSignal ? AbortSignal.any([outerSignal, timeout]) : timeout
  const response = await fetch(`${OSV_VULN_URL}/${encodeURIComponent(id)}`, { signal })
  if (!response.ok) {
    throw new Error(`OSV 漏洞详情接口返回 HTTP ${response.status}`)
  }
  const data = await response.json()
  if (!data || typeof data !== 'object') throw new Error(`OSV 漏洞详情格式异常：${id}`)
  vulnDetailCache.set(id, data)
  return data
}

async function queryOsvBatchChunk(deps, outerSignal) {
  const timeout = AbortSignal.timeout(BATCH_TIMEOUT_MS)
  const signal = outerSignal ? AbortSignal.any([outerSignal, timeout]) : timeout
  const response = await fetch(OSV_BATCH_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      queries: deps.map((dep) => ({
        package: { ecosystem: dep.ecosystem, name: dep.package },
        version: dep.version,
      })),
    }),
    signal,
  })
  if (!response.ok) {
    throw new Error(`OSV 批量接口返回 HTTP ${response.status}`)
  }
  const data = await response.json()
  const list = Array.isArray(data?.results) ? data.results : []
  if (list.length !== deps.length) {
    throw new Error('OSV 批量接口返回条数与请求不一致')
  }
  const ids = new Set()
  for (const result of list) {
    for (const stub of Array.isArray(result?.vulns) ? result.vulns : []) {
      if (typeof stub?.id === 'string' && stub.id) ids.add(stub.id)
    }
  }
  const details = new Map()
  try {
    await mapLimit([...ids], DETAIL_CONCURRENCY, async (id) => {
      details.set(id, await fetchVulnDetail(id, outerSignal))
    })
  } catch (error) {
    // 任一详情拉取失败都退化为逐个查询，避免漏报漏洞
    throw new Error(`OSV 漏洞详情拉取失败：${error?.message ?? error}`)
  }
  return deps.map((dep, index) => {
    const result = list[index] ?? {}
    if (result.error) return { dep, error: String(result.error) }
    const raw = Array.isArray(result.vulns) ? result.vulns : []
    const vulns = raw.map((stub) => normalizeVuln(details.get(stub?.id), dep.package))
    return { dep, vulns }
  })
}

/** 批量查询依赖漏洞（每批 100 个）；批量接口失败时退化为逐个查询，单个依赖失败只影响自身。 */
async function queryOsvDeps(deps, outerSignal) {
  const outcomes = new Array(deps.length)
  const chunks = []
  for (let i = 0; i < deps.length; i += OSV_BATCH_SIZE) {
    chunks.push({ start: i, items: deps.slice(i, i + OSV_BATCH_SIZE) })
  }
  await mapLimit(chunks, 2, async (chunk) => {
    let results
    try {
      results = await queryOsvBatchChunk(chunk.items, outerSignal)
    } catch {
      results = await mapLimit(chunk.items, QUERY_CONCURRENCY, async (dep) => {
        try {
          return { dep, vulns: await queryOsvVulns(dep.ecosystem, dep.package, dep.version, outerSignal) }
        } catch (error) {
          return { dep, error: error?.message ?? String(error) }
        }
      })
    }
    results.forEach((item, offset) => {
      outcomes[chunk.start + offset] = item
    })
  })
  return outcomes
}

export const vulnLookupTool = {
  name: 'vuln_lookup',
  description:
    '查询某个开源组件指定版本在 OSV 公开漏洞库中的已知漏洞（CVE/GHSA），并用 EPSS（被利用概率）与 CISA KEV（已被真实利用清单）排风险优先级，返回严重度与修复版本。当用户询问某个依赖或组件是否安全、有哪些已知漏洞、要不要升级时调用。只查询公开漏洞情报，不扫描目标、不验证利用。',
  parameters: {
    type: 'object',
    properties: {
      ecosystem: {
        type: 'string',
        description: '包生态（OSV 名称），例如 npm、PyPI、Maven、Go、NuGet、RubyGems、crates.io',
      },
      package: { type: 'string', description: '开源包名，例如 lodash' },
      version: { type: 'string', description: '版本号，例如 4.17.20' },
    },
    required: ['ecosystem', 'package', 'version'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        query: { type: 'string' },
        count: { type: 'number' },
        vulns: { type: 'array', items: VULN_SCHEMA },
      },
      required: ['text', 'query', 'count', 'vulns'],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'vuln-lookup',
      query: value.query,
      count: value.count,
      vulns: value.vulns,
    }),
  },
  async execute(args, exec) {
    const ecosystem = String(args?.ecosystem ?? '').trim()
    const pkg = String(args?.package ?? '').trim()
    const version = String(args?.version ?? '').trim()
    if (!ecosystem || !pkg || !version) {
      throw new Error('vuln_lookup 需要 ecosystem、package、version 三个非空参数')
    }
    const raw = await queryOsvVulns(ecosystem, pkg, version, exec?.signal)
    await enrichVulns(raw, exec?.signal)
    const vulns = sortVulns(raw)
    return {
      text: summarize({ ecosystem, pkg, version }, vulns),
      query: `${pkg}@${version} (${ecosystem})`,
      count: vulns.length,
      vulns,
    }
  },
}

// ---------- 依赖清单批量扫描 ----------

const EXACT_VERSION_RE = /^[\^~=]?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/
const LOWER_BOUND_RE = /^>=?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\s|$)/
const LOCAL_SPEC_RE = /^(workspace:|link:|file:|portal:|catalog:)/
const NON_REGISTRY_SPEC_RE = /^(git\+|git:|github:|gitlab:|bitbucket:|https?:|ssh:|npm:)|\.tgz(?:\b|$)/

function parseVersionSpec(spec) {
  const match = EXACT_VERSION_RE.exec(String(spec ?? '').trim())
  return match ? match[1] : null
}

/**
 * 解析 package.json 的版本声明，区分五类：
 * - version：精确版本 / `^` / `~` / `=` 前缀（取版本号查询，语义为下界）
 * - range：`>=1.2.3`、`>1.2.3`、`>=1.2.3 <2.0.0` 等范围声明（抽出下界版本查询）
 * - local：`workspace:` / `link:` / `file:` / `portal:` / `catalog:`（本地包，不查 OSV）
 * - non-registry：git / http(s) / github: / npm: 别名 / tarball（不在 OSV 坐标覆盖内）
 * - unlocated：`*`、`latest`、`x`、`1.x`、空声明等无法定位实际版本
 */
function classifyVersionSpec(spec) {
  const raw = String(spec ?? '').trim()
  if (!raw) return { type: 'unlocated', version: null, raw }
  if (LOCAL_SPEC_RE.test(raw)) return { type: 'local', version: null, raw }
  if (NON_REGISTRY_SPEC_RE.test(raw)) return { type: 'non-registry', version: null, raw }
  const exact = EXACT_VERSION_RE.exec(raw)
  if (exact) return { type: 'version', version: exact[1], raw }
  const lower = LOWER_BOUND_RE.exec(raw)
  if (lower) return { type: 'range', version: lower[1], raw }
  return { type: 'unlocated', version: null, raw }
}

function parsePackageJson(text) {
  const data = JSON.parse(text)
  const deps = []
  const skipped = []
  const localDeps = []
  let unlocated = false
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const group = data?.[field]
    if (!group || typeof group !== 'object') continue
    for (const [pkg, spec] of Object.entries(group)) {
      const info = classifyVersionSpec(spec)
      if (info.type === 'version') {
        deps.push({ ecosystem: 'npm', package: pkg, version: info.version })
      } else if (info.type === 'range') {
        deps.push({ ecosystem: 'npm', package: pkg, version: info.version, rangeSpec: info.raw })
      } else if (info.type === 'local') {
        localDeps.push(`${pkg}（${info.raw.slice(0, 60)}）`)
      } else if (info.type === 'non-registry') {
        skipped.push(`${pkg}（非 registry 版本，不在 OSV 坐标覆盖内：${info.raw.slice(0, 60)}）`)
      } else {
        unlocated = true
        skipped.push(`${pkg}（${info.raw || '空声明'}）`)
      }
    }
  }
  return { deps, skipped, meta: { localDeps, local: localDeps.length, unlocated } }
}

/** 反查 npm package-lock 中各包的引入方（v2/v3 看 packages[*].dependencies，v1 看嵌套树）。 */
function collectNpmLockParents(data) {
  const parents = {}
  const add = (childName, parentName) => {
    const list = parents[childName] ?? (parents[childName] = [])
    if (!list.includes(parentName) && list.length < 50) list.push(parentName)
  }
  const packages = data?.packages
  if (packages && typeof packages === 'object') {
    for (const [key, info] of Object.entries(packages)) {
      if (info?.link === true) continue
      const parentName =
        key === '' ? '根依赖' : key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length)
      for (const field of ['dependencies', 'optionalDependencies']) {
        for (const depName of Object.keys(info?.[field] ?? {})) add(depName, parentName)
      }
    }
    return parents
  }
  const walk = (tree, parentName) => {
    for (const [pkg, info] of Object.entries(tree ?? {})) {
      if (parentName) add(pkg, parentName)
      if (info?.dependencies) walk(info.dependencies, pkg)
    }
  }
  walk(data?.dependencies, '根依赖')
  return parents
}

function parsePackageLock(text) {
  const data = JSON.parse(text)
  const deps = []
  const skipped = []
  const meta = { lockfileVersion: Number(data?.lockfileVersion) || 0, direct: 0, transitive: 0, lockLabel: '' }
  meta.lockLabel = `lockfile${meta.lockfileVersion ? ` v${meta.lockfileVersion}` : ''}`
  const parents = collectNpmLockParents(data)
  const packages = data?.packages
  if (packages && typeof packages === 'object') {
    const root = packages[''] ?? {}
    const directNames = new Set(
      ['dependencies', 'devDependencies', 'optionalDependencies']
        .flatMap((field) => Object.keys(root?.[field] ?? {}))
        .map((name) => name.toLowerCase()),
    )
    for (const [key, info] of Object.entries(packages)) {
      if (!key.startsWith('node_modules/') || info?.link === true) continue
      const name = key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length)
      const version = String(info?.version ?? '').trim()
      if (!/^\d+\.\d+\.\d+/.test(version)) {
        skipped.push(`${name}（${version || '缺少 version 字段'}）`)
        continue
      }
      deps.push({ ecosystem: 'npm', package: name, version, direct: directNames.has(name.toLowerCase()) })
    }
    return { deps, skipped, meta, parents }
  }
  // lockfile v1：dependencies 为嵌套树，没有根依赖清单，无法区分直接/传递依赖
  meta.direct = null
  const walk = (tree) => {
    for (const [pkg, info] of Object.entries(tree ?? {})) {
      const version = String(info?.version ?? '').trim()
      if (/^\d+\.\d+\.\d+/.test(version)) deps.push({ ecosystem: 'npm', package: pkg, version })
      if (info?.dependencies) walk(info.dependencies)
    }
  }
  walk(data?.dependencies)
  return { deps, skipped, meta, parents }
}

function parseRequirements(text) {
  const deps = []
  const skipped = []
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim()
    if (!line || line.startsWith('-')) continue
    const match = /^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*===?\s*([0-9][0-9A-Za-z.+!-]*)$/.exec(line)
    if (match) deps.push({ ecosystem: 'PyPI', package: match[1], version: match[3] })
    else skipped.push(line.slice(0, 60))
  }
  return { deps, skipped }
}

function detectManifestKind(file) {
  const fileName = basename(file).toLowerCase()
  if (fileName === 'package.json') return 'npm-package'
  if (fileName === 'package-lock.json' || fileName === 'npm-shrinkwrap.json') return 'npm-lock'
  if (fileName === 'pnpm-lock.yaml' || fileName === 'pnpm-lock.yml') return 'pnpm-lock'
  if (fileName === 'yarn.lock') return 'yarn-lock'
  if (fileName === 'cargo.lock') return 'cargo-lock'
  if (fileName === 'go.mod') return 'go-mod'
  if (/^requirements.*\.txt$/.test(fileName)) return 'requirements-txt'
  return null
}

const LOCK_KINDS = new Set(['npm-lock', 'pnpm-lock', 'yarn-lock', 'cargo-lock', 'go-mod'])

/** 是否 lockfile 类清单（覆盖传递依赖、使用更高扫描上限、vuln_fix 拒绝直接改写）。 */
function isLockKind(kind) {
  return LOCK_KINDS.has(kind)
}

/** Go 模块路径、crates.io 包名与 Maven 坐标大小写敏感，去重时保留原样。 */
const CASE_SENSITIVE_ECOSYSTEMS = new Set(['Go', 'crates.io', 'Maven'])

function depDedupeKey(dep) {
  const raw = `${dep.ecosystem}:${dep.package}@${dep.version}`
  return CASE_SENSITIVE_ECOSYSTEMS.has(dep.ecosystem) ? raw : raw.toLowerCase()
}

function uniqueDeps(deps) {
  const seen = new Map()
  const out = []
  for (const dep of deps) {
    const key = depDedupeKey(dep)
    const existing = seen.get(key)
    if (existing) {
      if (dep.direct) existing.direct = true
      continue
    }
    const copy = { ...dep }
    seen.set(key, copy)
    out.push(copy)
  }
  return out
}

/** 超出单次扫描上限时优先保留直接依赖，其余按包名排序截断。 */
export function truncateDeps(deps, limit = MAX_LOCK_DEPS) {
  return [...deps]
    .sort((a, b) => {
      const ad = a.direct === true ? 0 : 1
      const bd = b.direct === true ? 0 : 1
      if (ad !== bd) return ad - bd
      const byPkg = a.package.localeCompare(b.package)
      if (byPkg !== 0) return byPkg
      return a.version.localeCompare(b.version, 'en', { numeric: true })
    })
    .slice(0, limit)
}

function stripPeerSuffix(value) {
  return String(value ?? '').replace(/\(.*$/, '')
}

/** 记录「谁把它带进来的」：parents[childName 或 childName@version] = [parentLabel...] */
function addParent(parents, childKey, parentLabel) {
  const key = String(childKey ?? '')
  if (!key || !parentLabel) return
  const list = parents[key] ?? (parents[key] = [])
  if (!list.includes(parentLabel) && list.length < 50) list.push(parentLabel)
}

function lookupParents(parents, item) {
  if (!parents) return []
  const exact = parents[`${item.package}@${item.version}`]
  if (Array.isArray(exact) && exact.length > 0) return exact
  const byName = parents[item.package]
  return Array.isArray(byName) ? byName : []
}

/** 取 `name@version(peer)(peer)` / `/name@version(peer)` 里的名字与版本（先剥离 peer 后缀，再从最后一个 @ 切分）。 */
function splitPnpmKey(rawKey) {
  const body = stripPeerSuffix(String(rawKey ?? '').replace(/^\//, '')).trim()
  const at = body.lastIndexOf('@')
  if (at <= 0) return null
  return { name: body.slice(0, at), version: body.slice(at + 1) }
}

const PNPM_URL_SPEC_RE = /^(https?:|git\+|github\.com\/|gitlab\.com\/|bitbucket\.org\/)/
const PNPM_LOCAL_SPEC_RE = /^(link:|file:|workspace:)/

const yamlLineKey = (line) => line.trim().replace(/:\s*$/, '').replace(/^['"]|['"]$/g, '')

/** 反查 pnpm lockfile 各包的引入方：importers（直接依赖）+ snapshots（v9）/ packages（v6）的依赖映射。 */
function collectPnpmParents(text) {
  const parents = {}
  let section = ''
  let entry = ''
  let inDeps = false
  let importer = ''
  let importerGroup = ''
  let importerPkg = ''
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const ind = line.length - line.trimStart().length
    if (ind === 0) {
      section = yamlLineKey(line)
      entry = ''
      inDeps = false
      importer = ''
      importerGroup = ''
      importerPkg = ''
      continue
    }
    if (section === 'snapshots' || section === 'packages') {
      if (ind === 2) {
        inDeps = false
        entry = ''
        if (trimmed.endsWith(':') || /:\s*\{\}\s*$/.test(trimmed)) {
          const parts = splitPnpmKey(yamlLineKey(line))
          if (parts) entry = `${parts.name}@${stripPeerSuffix(parts.version)}`
        }
        continue
      }
      if (ind === 4) {
        inDeps = /^(dependencies|optionalDependencies):\s*$/.test(trimmed)
        continue
      }
      if (inDeps && ind === 6 && entry) {
        const m = /^(['"]?)([^:'"]+)\1:\s*(\S.*)$/.exec(trimmed)
        if (m) {
          const childName = m[2].trim()
          const childSpec = m[3].trim().replace(/^['"]|['"]$/g, '')
          const childVersion = stripPeerSuffix(childSpec)
          if (PNPM_LOCAL_SPEC_RE.test(childSpec) || PNPM_URL_SPEC_RE.test(childSpec)) continue
          if (/^\d+\.\d+\.\d+/.test(childVersion)) addParent(parents, `${childName}@${childVersion}`, entry)
        }
      }
      continue
    }
    if (section === 'importers') {
      if (ind === 2 && trimmed.endsWith(':')) {
        importer = yamlLineKey(line)
        importerGroup = ''
        importerPkg = ''
        continue
      }
      if (ind === 4 && trimmed.endsWith(':')) {
        importerGroup = /^(dependencies|devDependencies|optionalDependencies)$/.test(yamlLineKey(line))
          ? yamlLineKey(line)
          : ''
        importerPkg = ''
        continue
      }
      if (!importerGroup) continue
      if (ind === 6) {
        const inline = /^(['"]?[^'":]+['"]?):\s+(\S.*)$/.exec(trimmed)
        if (inline) {
          const pkg = inline[1].replace(/^['"]|['"]$/g, '')
          const spec = inline[2].trim().replace(/^['"]|['"]$/g, '')
          const version = stripPeerSuffix(spec)
          if (!PNPM_LOCAL_SPEC_RE.test(spec) && !PNPM_URL_SPEC_RE.test(spec) && /^\d+\.\d+\.\d+/.test(version)) {
            addParent(parents, `${pkg}@${version}`, `根依赖${importer && importer !== '.' ? `（${importer}）` : ''}`)
          }
          continue
        }
        if (trimmed.endsWith(':')) importerPkg = yamlLineKey(line)
        continue
      }
      if (importerPkg && ind === 8) {
        const m = /^version:\s+(.+)$/.exec(trimmed)
        if (m) {
          const spec = m[1].trim().replace(/^['"]|['"]$/g, '')
          const version = stripPeerSuffix(spec)
          if (!PNPM_LOCAL_SPEC_RE.test(spec) && !PNPM_URL_SPEC_RE.test(spec) && /^\d+\.\d+\.\d+/.test(version)) {
            addParent(parents, `${importerPkg}@${version}`, `根依赖${importer && importer !== '.' ? `（${importer}）` : ''}`)
          }
        }
      }
    }
  }
  return parents
}

/**
 * pnpm-lock.yaml 窄解析器（零依赖，不引 YAML 库）。
 * 只认 pnpm lockfile 的固定缩进结构：lockfileVersion 6 / 9。
 * - importers 段：直接依赖（monorepo 多个 importer 全部记为 direct）
 * - packages 段：全量实际安装版本（含传递依赖）；snapshots 段键与 packages 重复，跳过
 * - 版本带 (peer@x) 后缀需剥离；link:/file:/workspace: 记为本地包，不查 OSV；
 *   tarball / git URL 无法映射到 OSV 坐标，落 skipped。
 */
function parsePnpmLock(text) {
  const verMatch = /^lockfileVersion:\s*['"]?([\d.]+)/m.exec(text)
  const lockfileVersion = verMatch ? Number(verMatch[1]) : NaN
  if (!Number.isFinite(lockfileVersion) || lockfileVersion < 6) {
    throw new Error(
      `无法识别 pnpm lockfileVersion（读到：${verMatch ? verMatch[1] : '缺失'}）。支持 6.x 与 9.x；请升级插件或改用 package.json 扫描。`,
    )
  }
  const deps = []
  const skipped = []
  const localDeps = []
  const meta = { lockfileVersion, lockLabel: `pnpm-lock v${lockfileVersion}`, importers: 0 }
  const indentOf = (line) => line.length - line.trimStart().length

  const pushVersion = (pkg, raw, direct) => {
    const spec = String(raw ?? '').trim().replace(/^['"]|['"]$/g, '')
    if (!spec) return
    if (PNPM_LOCAL_SPEC_RE.test(spec)) {
      localDeps.push(`${pkg}（${spec.slice(0, 60)}）`)
      return
    }
    if (PNPM_URL_SPEC_RE.test(spec)) {
      skipped.push(`${pkg}（非 registry 版本，不在 OSV 坐标覆盖内：${spec.slice(0, 60)}）`)
      return
    }
    const version = stripPeerSuffix(spec)
    if (/^\d+\.\d+\.\d+/.test(version)) deps.push({ ecosystem: 'npm', package: pkg, version, direct })
    else skipped.push(`${pkg}（${spec.slice(0, 60)}）`)
  }

  let section = ''
  let group = ''
  let importPkg = ''
  let sawImporters = false
  let sawPackages = false

  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const ind = indentOf(line)
    if (ind === 0) {
      section = yamlLineKey(line)
      group = ''
      importPkg = ''
      continue
    }

    if (section === 'importers') {
      sawImporters = true
      if (ind === 2 && trimmed.endsWith(':')) {
        meta.importers += 1
        group = ''
        importPkg = ''
        continue
      }
      if (ind === 4 && trimmed.endsWith(':')) {
        const g = yamlLineKey(line)
        group = /^(dependencies|devDependencies|optionalDependencies)$/.test(g) ? g : ''
        importPkg = ''
        continue
      }
      if (group) {
        if (ind === 6) {
          // v6 内联写法：foo: 1.0.0(bar@2.0.0)
          const inline = /^(['"]?[^'":]+['"]?):\s+(\S.*)$/.exec(trimmed)
          if (inline) {
            pushVersion(inline[1].replace(/^['"]|['"]$/g, ''), inline[2], true)
            continue
          }
          if (trimmed.endsWith(':')) {
            importPkg = yamlLineKey(line)
            continue
          }
        }
        if (importPkg && ind === 8) {
          // v9 写法：包名块下 specifier / version 两行
          const m = /^(specifier|version):\s+(.+)$/.exec(trimmed)
          if (m && m[1] === 'version') pushVersion(importPkg, m[2], true)
        }
      }
      continue
    }

    if (section === 'packages') {
      if (
        ind === 2 &&
        (trimmed.endsWith(':') || /:\s*\{\s*\}\s*$/.test(trimmed)) &&
        !/^(requires|transitivePeerDependencies|dev|optional):/.test(trimmed)
      ) {
        sawPackages = true
        const parts = splitPnpmKey(yamlLineKey(line))
        if (!parts) {
          skipped.push(`无法解析的 packages 键：${yamlLineKey(line).slice(0, 60)}`)
          continue
        }
        pushVersion(parts.name, parts.version, false)
      }
    }
  }
  if (!sawPackages) {
    skipped.push('pnpm-lock.yaml 未找到 packages 段：可能不是 pnpm lockfile，或版本格式不受支持')
  }
  return {
    deps,
    skipped,
    meta: {
      ...meta,
      localDeps,
      local: localDeps.length,
      importers: meta.importers || (sawImporters ? 1 : 0),
    },
    parents: collectPnpmParents(text),
  }
}

/** 解析 yarn 描述符 `name@range`（支持 `@scope/name`、`npm:` 协议与 `npm:alias@range` 别名）。 */
function parseYarnDescriptor(rawDesc) {
  const d = String(rawDesc ?? '')
    .trim()
    .replace(/^["']|["']$/g, '')
  if (!d) return null
  const at = d.startsWith('@') ? d.indexOf('@', 1) : d.indexOf('@')
  if (at <= 0) return { name: d, range: '' }
  let name = d.slice(0, at)
  let range = d.slice(at + 1)
  if (range.startsWith('npm:')) {
    const inner = range.slice(4)
    const alias = /^(@?[^@\s]+)@(.+)$/.exec(inner)
    if (alias && !/^[\^~<>=*\d]/.test(inner)) {
      name = alias[1]
      range = alias[2]
    } else {
      range = inner
    }
  }
  return { name, range }
}

/** 反查 yarn.lock 各包的引入方（v1 与 berry 的 dependencies / optionalDependencies 块）。 */
function collectYarnParents(text) {
  const parents = {}
  let entry = null
  let inDeps = false
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const ind = line.length - line.trimStart().length
    if (ind === 0) {
      inDeps = false
      entry = null
      if (!trimmed.endsWith(':')) continue
      const header = trimmed.replace(/:\s*$/, '')
      if (/^__metadata$/.test(header)) continue
      const desc = parseYarnDescriptor(header.split(',')[0])
      entry = desc?.name ?? null
      continue
    }
    if (!entry) continue
    if (ind === 2) {
      inDeps = /^(dependencies|optionalDependencies):\s*$/.test(trimmed)
      continue
    }
    if (inDeps && ind >= 4) {
      let child = ''
      const berry = /^(['"]?)(@?[^:'"\s]+)\1:\s*(.+)$/.exec(trimmed)
      if (berry) {
        child = berry[2]
      } else {
        const v1 = /^['"]?(@?[^'"\s]+)['"]?\s+['"]/.exec(trimmed)
        if (v1) child = v1[1]
      }
      if (child) addParent(parents, child, entry)
    }
  }
  return parents
}

/**
 * yarn.lock 窄解析器（零依赖），支持 Yarn Classic（v1）与 Yarn Berry（v2+）。
 * - v1：`name@^1.0.0, name@>=1:` 头部 + 缩进 2 的 `version "x.y.z"`
 * - berry：`"name@npm:^1.0.0":` + 缩进 2 的 `version: x.y.z`；`__metadata:` 跳过
 * - 两种格式都没有根依赖清单，直接/传递无法区分 → meta.direct = null
 * - workspace:/link:/file:/portal: 记为本地包；git / tarball 无版本时落 skipped
 */
const YARN_REGISTRY_RE = /^https?:\/\/registry\.(?:yarnpkg\.com|npmjs\.org)\//
const YARN_REMOTE_RE = /^(https?:|git\+|git:|github:|gitlab:|bitbucket:|ssh:)/

function parseYarnLock(text) {
  const lines = text.split(/\r?\n/)
  const isBerry =
    lines.some((line) => /^__metadata:\s*$/.test(line)) || lines.some((line) => /^\s{2,}version:\s/.test(line))
  const lockLabel = isBerry ? 'yarn.lock berry' : 'yarn.lock v1'
  const deps = []
  const skipped = []
  const localDeps = []
  let current = null

  const flush = () => {
    if (!current) return
    const cur = current
    current = null
    const first = cur.descriptors[0]
    if (!first) return
    if (cur.local) {
      localDeps.push(`${first.name}（${cur.local.slice(0, 60)}）`)
      return
    }
    if (cur.remote) {
      skipped.push(`${first.name}（非 registry 版本，不在 OSV 坐标覆盖内：${cur.remote.slice(0, 60)}）`)
      return
    }
    if (cur.resolvedUrl && !YARN_REGISTRY_RE.test(cur.resolvedUrl)) {
      skipped.push(`${first.name}（非 registry 来源，不在 OSV 坐标覆盖内：${cur.resolvedUrl.slice(0, 60)}）`)
      return
    }
    const version = String(cur.version ?? '').trim()
    if (!/^\d+\.\d+\.\d+/.test(version)) {
      skipped.push(`${first.name}（${version || '缺少 version 字段'}）`)
      return
    }
    deps.push({ ecosystem: 'npm', package: first.name, version })
  }

  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const ind = line.length - line.trimStart().length
    if (ind === 0) {
      flush()
      if (!trimmed.endsWith(':')) continue
      if (/^__metadata:/.test(trimmed)) {
        current = { skip: true, descriptors: [] }
        continue
      }
      const header = trimmed.replace(/:\s*$/, '')
      const descriptors = header.split(',').map(parseYarnDescriptor).filter(Boolean)
      const localDesc = descriptors.find((d) => /^(workspace:|link:|file:|portal:)/.test(d.range))
      const remoteDesc = descriptors.find((d) => YARN_REMOTE_RE.test(d.range))
      current = {
        descriptors,
        version: '',
        local: localDesc ? localDesc.range : '',
        remote: remoteDesc ? remoteDesc.range : '',
        resolvedUrl: '',
      }
      continue
    }
    if (!current || current.skip) continue
    if (ind <= 2) {
      const v1 = /^version\s+"([^"]+)"/.exec(trimmed)
      const v2 = /^version:\s*['"]?([^'"\s]+)['"]?/.exec(trimmed)
      if (v1) {
        current.version = v1[1]
        continue
      }
      if (v2) {
        current.version = v2[1]
        continue
      }
      const res = /^resolved\s+"([^"]+)"/.exec(trimmed)
      if (res) current.resolvedUrl = res[1]
    }
  }
  flush()
  if (deps.length === 0 && skipped.length === 0 && localDeps.length === 0) {
    skipped.push('yarn.lock 未解析出任何依赖条目：可能格式不受支持')
  }
  return {
    deps,
    skipped,
    meta: { lockLabel, direct: null, transitive: 0, localDeps, local: localDeps.length },
    parents: collectYarnParents(text),
  }
}

/**
 * Cargo.lock 窄解析器：只取 `[[package]]` 块里的 name / version / source。
 * - registry+ / sparse+ 来源 → crates.io 生态，按 name@version 查询（同名多版本都保留）
 * - git+ 来源 → skipped（非 registry）；无 source（本地路径依赖 / 工作区根包）→ localDeps
 */
function parseCargoLock(text) {
  const deps = []
  const skipped = []
  const localDeps = []
  const blocks = []
  let cur = null
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    if (/^\[\[package\]\]$/.test(line)) {
      cur = {}
      blocks.push(cur)
      continue
    }
    if (line.startsWith('[')) {
      cur = null
      continue
    }
    if (!cur) continue
    const m = /^([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"/.exec(line)
    if (m) cur[m[1]] = m[2]
  }
  if (blocks.length === 0) {
    throw new Error('无法识别 Cargo.lock：未找到 [[package]] 段，请确认文件由 cargo 生成')
  }
  for (const pkg of blocks) {
    const name = String(pkg.name ?? '').trim()
    const version = String(pkg.version ?? '').trim()
    if (!name) continue
    const source = String(pkg.source ?? '').trim()
    if (!version) {
      skipped.push(`${name}（缺少 version 字段）`)
      continue
    }
    if (!source) {
      localDeps.push(`${name}（本地包/工作区，${version}）`)
      continue
    }
    if (/^(registry\+|sparse\+)/.test(source)) {
      if (/^\d+\.\d+\.\d+/.test(version)) deps.push({ ecosystem: 'crates.io', package: name, version })
      else skipped.push(`${name}（${version}）`)
      continue
    }
    skipped.push(`${name}（非 registry 来源，不在 OSV 坐标覆盖内：${source.slice(0, 60)}）`)
  }
  return {
    deps,
    skipped,
    meta: { lockLabel: 'Cargo.lock', direct: null, transitive: 0, localDeps, local: localDeps.length },
  }
}

/**
 * go.mod 窄解析器：只解析 require 段（块内与单行），忽略 replace / exclude / retract。
 * - `// indirect` 是唯一自带直接/传递标记的格式：direct = !indirect
 * - 版本保留 `v` 前缀原样（OSV 的 Go 生态同时接受 v1.9.0 与 1.9.0）
 */
function parseGoMod(text) {
  const deps = []
  const skipped = []
  let block = ''
  const handleRequire = (rawLine) => {
    const m = /^(\S+)\s+(v\S+)(?:\s*\/\/\s*(.*))?$/.exec(rawLine.trim())
    if (!m) return
    const mod = m[1]
    const version = m[2]
    const indirect = /(^|\s)indirect(\s|$)/.test(m[3] ?? '')
    if (!/^v\d+\.\d+\.\d+/.test(version)) {
      skipped.push(`${mod}（${version}）`)
      return
    }
    deps.push({ ecosystem: 'Go', package: mod, version, direct: !indirect })
  }
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('//')) continue
    if (block) {
      if (/^\)\s*(?:\/\/.*)?$/.test(trimmed)) {
        block = ''
        continue
      }
      if (block === 'require') handleRequire(trimmed)
      continue
    }
    const open = /^(require|replace|exclude|retract)\s*\(\s*(?:\/\/.*)?$/.exec(trimmed)
    if (open) {
      block = open[1]
      continue
    }
    const single = /^require\s+(\S+\s+v\S+.*)$/.exec(trimmed)
    if (single) handleRequire(single[1])
  }
  if (deps.length === 0 && skipped.length === 0) {
    skipped.push('go.mod 未解析出任何 require 依赖条目：可能格式不受支持')
  }
  return {
    deps,
    skipped,
    meta: { lockLabel: 'go.mod', direct: 0, transitive: 0, localDeps: [], local: 0 },
  }
}

const PARSERS = {
  'npm-package': parsePackageJson,
  'npm-lock': parsePackageLock,
  'pnpm-lock': parsePnpmLock,
  'yarn-lock': parseYarnLock,
  'cargo-lock': parseCargoLock,
  'go-mod': parseGoMod,
  'requirements-txt': parseRequirements,
}

/** 按 lockfile 类型给出只读的升级/排查命令（不会执行，也不会写文件）。 */
function lockCommands(kind, item, target) {
  const pkg = item.package
  const at = target ? `@${target}` : ''
  switch (kind) {
    case 'npm-lock':
      return [target ? `npm install ${pkg}@${target}` : `npm install ${pkg}@latest`, 'npm audit fix']
    case 'pnpm-lock':
      return [target ? `pnpm update ${pkg}@${target}` : `pnpm update ${pkg}`, `pnpm why ${pkg}`]
    case 'yarn-lock':
      return [target ? `yarn up ${pkg}${at}` : `yarn up ${pkg}`, `yarn why ${pkg}`]
    case 'cargo-lock':
      return [target ? `cargo update -p ${pkg} --precise ${target}` : `cargo update -p ${pkg}`, `cargo tree -i ${pkg}`]
    case 'go-mod': {
      const v = target ? (target.startsWith('v') ? target : `v${target}`) : ''
      return [v ? `go get ${pkg}@${v}` : `go get ${pkg}@latest`, `go mod why ${pkg}`]
    }
    default:
      return []
  }
}

/** 生成可直接粘贴的依赖覆盖片段（字符串，仅作参考；绝不写入文件）。 */
function lockOverrideTemplate(kind, item, target) {
  const version = target || '<修复版本>'
  if (kind === 'npm-lock') return JSON.stringify({ overrides: { [item.package]: version } }, null, 2)
  if (kind === 'pnpm-lock') return JSON.stringify({ pnpm: { overrides: { [item.package]: version } } }, null, 2)
  if (kind === 'yarn-lock') return JSON.stringify({ resolutions: { [item.package]: version } }, null, 2)
  return ''
}

/** 取该漏洞依赖所有漏洞里高于当前版本的最高修复版本（用于生成建议命令/覆盖片段）。 */
function highestFixedVersion(item) {
  const fixes = [...new Set(item.vulns.flatMap((vuln) => vuln.fixed ?? []))]
    .map((fix) => parseSemver(fix))
    .filter((parsed) => parsed && compareSemver(parsed, item.version) > 0)
    .sort(compareSemver)
  return fixes.length > 0 ? formatSemver(fixes[fixes.length - 1]) : ''
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length)
  let cursor = 0
  const run = async () => {
    while (cursor < items.length) {
      const index = cursor++
      results[index] = await worker(items[index])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run))
  return results
}

function lockfileNote(kind, meta) {
  if (!isLockKind(kind)) return ''
  const label = meta?.lockLabel || `lockfile${meta?.lockfileVersion ? ` v${meta.lockfileVersion}` : ''}`
  const split = Number.isFinite(meta?.direct)
    ? `，直接 ${meta.direct} 个 / 传递 ${meta.transitive} 个`
    : '，含传递依赖'
  const local = meta?.local > 0 ? `，本地包 ${meta.local} 个未查询` : ''
  return `（${label}${split}${local}）`
}

function summarizeManifest(scan) {
  const { manifest, scanned, skipped, failed, vulnerable } = scan
  const meta = scan.meta ?? {}
  const notes = []
  if (meta.local > 0) notes.push(`本地/工作区包 ${meta.local} 个未查询 OSV。`)
  if (Array.isArray(meta.rangeDeps) && meta.rangeDeps.length > 0) {
    notes.push(`其中 ${meta.rangeDeps.length} 个为范围声明（>= / >），按下界版本查询。`)
  }
  if (meta.unlocated) notes.push('范围声明无法定位实际版本，请扫描同目录 lockfile。')
  if (meta.suggestion) notes.push(`${meta.suggestion}。`)
  const head =
    `扫描 ${manifest}${lockfileNote(scan.kind, meta)}：解析 ${scanned} 个依赖` +
    (skipped.length > 0 ? `，跳过 ${skipped.length} 个无法定位精确版本或非 registry 的条目` : '') +
    '。' +
    notes.join('')
  const failNote = failed.length > 0 ? `另有 ${failed.length} 个依赖查询失败。` : ''
  if (vulnerable.length === 0) {
    return `${head}${failNote}未发现公开已知漏洞（仅代表 OSV 暂无记录，不等于绝对安全）。`
  }
  const top = vulnerable
    .slice(0, 6)
    .map((item) => {
      const fixes = [...new Set(item.vulns.flatMap((vuln) => vuln.fixed))].sort((a, b) =>
        a.localeCompare(b, 'en', { numeric: true }),
      )
      const kevCount = item.vulns.filter((vuln) => vuln.inKev).length
      const epssTop = topEpss(item.vulns)
      const fixText =
        fixes.length > 0 ? `，修复版本 ${fixes.slice(0, 3).join('/')}${fixes.length > 3 ? ' 等' : ''}` : ''
      return `${item.package}@${item.version}（${item.severity}，${item.vulns.length} 条${
        kevCount > 0 ? `，含 ${kevCount} 条 KEV` : ''
      }${epssTop >= 0 ? `，EPSS 最高 ${epssTop.toFixed(3)}` : ''}${fixText}）`
    })
    .join('；')
  const kevTotal = vulnerable.filter((item) => item.vulns.some((vuln) => vuln.inKev)).length
  const kevNote = kevTotal > 0 ? `其中 ${kevTotal} 个依赖含已在 CISA KEV 的漏洞，应最先处理；` : ''
  const topRank = vulnerable.reduce((max, item) => Math.max(max, SEVERITY_RANK[item.severity] ?? 0), 0)
  const highest = Object.keys(SEVERITY_RANK).find((name) => SEVERITY_RANK[name] === topRank) ?? 'UNKNOWN'
  return `${head}${vulnerable.length} 个依赖命中公开已知漏洞，最高 ${highest}；${failNote}按风险优先级（KEV > 严重度 > EPSS）处理：${kevNote}${top}。`
}

function riskComparePackages(a, b) {
  const aKev = a.vulns.filter((vuln) => vuln.inKev).length
  const bKev = b.vulns.filter((vuln) => vuln.inKev).length
  return (
    Number(bKev > 0) - Number(aKev > 0) ||
    bKev - aKev ||
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
    topEpss(b.vulns) - topEpss(a.vulns) ||
    b.vulns.length - a.vulns.length ||
    a.package.localeCompare(b.package)
  )
}

export const vulnScanManifestTool = {
  name: 'vuln_scan_manifest',
  description:
    '批量扫描项目依赖清单与 lockfile（package.json、package-lock.json / npm-shrinkwrap.json、pnpm-lock.yaml、yarn.lock、Cargo.lock、go.mod、requirements.txt），逐项查询 OSV 公开漏洞库，并用 EPSS 与 CISA KEV 排出风险优先级（KEV 已利用 > 严重度 > EPSS），返回存在已知漏洞的依赖、严重度与修复版本。扫描 lockfile 时解析实际安装版本，覆盖直接依赖与传递依赖（npm/pnpm/go.mod 自动区分直接/传递并统计数量，yarn.lock 无法区分时标注「含传递依赖」）；锁文件命中项还会反查引入方（parents），并给出对应包管理器的升级命令（commands）与依赖覆盖片段（overrideTemplate，只读，不修改文件）。扫描 package.json 时 `^`/`~`/`>=`/`>` 按下界版本查询，`*`/`latest`/`x` 等无法定位的列入跳过项，`workspace:`/`link:`/`file:` 本地包不查询 OSV；若同目录存在 package-lock.json / pnpm-lock.yaml / yarn.lock 会提示改扫。当用户想检查整个项目或仓库的依赖是否安全、做一次依赖体检、或想知道传递依赖有没有漏洞时调用。只读取本地清单并查询公开漏洞情报，不修改文件、不扫描网络目标。',
  parameters: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: '依赖清单文件路径，支持相对当前工作目录的相对路径或绝对路径',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        manifest: { type: 'string' },
        kind: { type: 'string' },
        meta: { type: 'object', additionalProperties: true },
        scanned: { type: 'number' },
        skipped: { type: 'array', items: { type: 'string' } },
        failed: { type: 'array', items: { type: 'string' } },
        vulnerable: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            properties: {
              package: { type: 'string' },
              version: { type: 'string' },
              ecosystem: { type: 'string' },
              severity: { type: 'string' },
              vulns: { type: 'array', items: VULN_SCHEMA },
              parents: { type: 'array', items: { type: 'string' } },
              commands: { type: 'array', items: { type: 'string' } },
              overrideTemplate: { type: 'string' },
            },
            required: ['package', 'version', 'ecosystem', 'severity', 'vulns'],
          },
        },
      },
      required: ['text', 'manifest', 'kind', 'meta', 'scanned', 'skipped', 'failed', 'vulnerable'],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'vuln-scan',
      manifest: value.manifest,
      scanned: value.scanned,
      vulnerable: value.vulnerable.map((item) => ({
        package: item.package,
        version: item.version,
        severity: item.severity,
        count: item.vulns.length,
        kevCount: item.vulns.filter((vuln) => vuln.inKev).length,
        topEpss: topEpss(item.vulns) >= 0 ? topEpss(item.vulns).toFixed(3) : '',
      })),
    }),
  },
  async execute(args, exec) {
    const scan = await runScan(args?.path, exec?.signal)
    return {
      text: summarizeManifest(scan),
      manifest: scan.manifest,
      kind: scan.kind,
      meta: scan.meta,
      scanned: scan.scanned,
      skipped: scan.skipped,
      failed: scan.failed,
      vulnerable: scan.vulnerable,
    }
  },
}

export async function runScan(rawPathArg, signal) {
  const rawPath = String(rawPathArg ?? '').trim()
  if (!rawPath) {
    throw new Error('需要 path 参数（依赖清单文件的路径）')
  }
  const manifest = resolve(rawPath)
  const kind = detectManifestKind(manifest)
  if (!kind) {
    throw new Error(
      '暂不支持的清单格式：目前支持 package.json、package-lock.json、npm-shrinkwrap.json、pnpm-lock.yaml、yarn.lock、Cargo.lock、go.mod、requirements*.txt（pom.xml、go.sum、composer.lock、Gemfile.lock 仍不支持）',
    )
  }
  let content
  try {
    content = await readFile(manifest, 'utf8')
  } catch (error) {
    throw new Error(`读取清单文件失败：${manifest}（${error?.code ?? error?.message ?? error}）`)
  }
  let parsed
  try {
    parsed = PARSERS[kind](content)
  } catch (error) {
    throw new Error(`解析清单文件失败：${error?.message ?? error}`)
  }
  let deps = uniqueDeps(parsed.deps)
  const skipped = [...new Set(parsed.skipped)]
  const meta = { ...(parsed.meta ?? {}) }
  meta.localDeps = Array.isArray(meta.localDeps) ? meta.localDeps : []
  meta.local = meta.localDeps.length
  meta.rangeDeps = deps
    .filter((dep) => dep.rangeSpec)
    .map((dep) => `${dep.package}@${dep.version}（声明：${dep.rangeSpec}，按下界查询）`)
  if (kind === 'npm-package') {
    const beside = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'].find((name) =>
      existsSync(join(dirname(manifest), name)),
    )
    if (beside) meta.suggestion = `检测到同目录 ${beside}，建议改扫它以获得实际安装版本与传递依赖`
  }
  if (isLockKind(kind)) {
    if (meta.direct === null) {
      meta.transitive = deps.length
    } else {
      const directCount = deps.filter((dep) => dep.direct).length
      meta.direct = directCount
      meta.transitive = deps.length - directCount
    }
  }
  const limit = isLockKind(kind) ? MAX_LOCK_DEPS : MAX_DEPS
  if (deps.length > limit) {
    const total = deps.length
    deps = truncateDeps(deps, limit)
    skipped.push(`其余 ${total - limit} 个依赖超出单次扫描上限（${limit}），已截断（已优先保留直接依赖）`)
  }
  const results = await queryOsvDeps(deps, signal)
  const allVulns = results.flatMap((item) => (item.error ? [] : item.vulns))
  try {
    await enrichVulns(allVulns, signal)
  } catch {
    // EPSS/KEV 富化失败不阻断主流程
  }
  const failed = []
  const vulnerable = []
  const clean = []
  for (const item of results) {
    if (item.error) {
      failed.push(`${item.dep.package}@${item.dep.version}（${item.error}）`)
      continue
    }
    if (item.vulns.length === 0) {
      clean.push(`${item.dep.package}@${item.dep.version}`)
      continue
    }
    const vulns = sortVulns(item.vulns)
    const severity = vulns.reduce(
      (top, vuln) => (SEVERITY_RANK[vuln.severity] > SEVERITY_RANK[top] ? vuln.severity : top),
      'UNKNOWN',
    )
    vulnerable.push({
      package: item.dep.package,
      version: item.dep.version,
      ecosystem: item.dep.ecosystem,
      severity,
      vulns,
    })
  }
  vulnerable.sort(riskComparePackages)
  if (isLockKind(kind)) {
    for (const item of vulnerable) {
      item.parents = lookupParents(parsed.parents, item).slice(0, 20)
      const target = highestFixedVersion(item)
      item.commands = lockCommands(kind, item, target)
      item.overrideTemplate = lockOverrideTemplate(kind, item, target)
    }
  }
  return { manifest, kind, meta, scanned: deps.length, skipped, failed, vulnerable, clean }
}

// ---------- Markdown 漏洞报告 ----------

function mdCell(value, max = 120) {
  const text = String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\s+/g, ' ')
    .trim()
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

function stampOf(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0')
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
}

function depFixList(item) {
  return [...new Set(item.vulns.flatMap((vuln) => vuln.fixed))].sort((a, b) =>
    a.localeCompare(b, 'en', { numeric: true }),
  )
}

export function buildMarkdown(scan) {
  const lines = []
  const generatedAt = new Date()
  const totalVulns = scan.vulnerable.reduce((sum, item) => sum + item.vulns.length, 0)
  const kevVulns = scan.vulnerable.reduce(
    (sum, item) => sum + item.vulns.filter((vuln) => vuln.inKev).length,
    0,
  )
  const kevDeps = scan.vulnerable.filter((item) => item.vulns.some((vuln) => vuln.inKev)).length

  const meta = scan.meta ?? {}
  const lockDetail = isLockKind(scan.kind)
    ? `，${meta.lockLabel || `lockfile${meta.lockfileVersion ? ` v${meta.lockfileVersion}` : ''}`}` +
      (Number.isFinite(meta.direct)
        ? `，直接依赖 ${meta.direct} 个 / 传递依赖 ${meta.transitive} 个`
        : '，含传递依赖') +
      (meta.local > 0 ? `，本地包 ${meta.local} 个未查询` : '')
    : ''
  lines.push('# 依赖漏洞扫描报告', '')
  lines.push(`- 生成时间：${generatedAt.toISOString().replace('T', ' ').replace(/\.\d+Z$/, '')} UTC`)
  lines.push(`- 依赖清单：\`${scan.manifest}\`（${scan.kind}${lockDetail}）`)
  lines.push(`- 解析依赖：${scan.scanned} 个（命中 ${scan.vulnerable.length} 个，未命中 ${scan.clean.length} 个，查询失败 ${scan.failed.length} 个）`)
  lines.push(`- 命中漏洞：共 ${totalVulns} 条（按依赖条目计），其中 CISA KEV ${kevVulns} 条，涉及 ${kevDeps} 个依赖`)
  lines.push(`- 跳过条目：${scan.skipped.length} 个（无法定位精确版本或非 registry 版本）`)
  if (Array.isArray(meta.rangeDeps) && meta.rangeDeps.length > 0) {
    lines.push(`- 范围声明：${meta.rangeDeps.length} 个（按下界版本查询，清单见文末）`)
  }
  if (meta.local > 0) lines.push(`- 本地/工作区包：${meta.local} 个（未查询 OSV）`)
  if (meta.suggestion) lines.push(`- 提示：${meta.suggestion}`)
  lines.push('')
  lines.push('> 排序规则：**CISA KEV 已利用 > 严重度（CVSS）> EPSS（被利用概率）**。EPSS 取值 0~1，越高表示未来 30 天越可能被利用。')
  lines.push('')

  if (scan.vulnerable.length > 0) {
    lines.push('## 修复顺序总览', '')
    lines.push('| 优先级 | 依赖 | 最高严重度 | 漏洞数 | 其中 KEV | 最高 EPSS | 建议修复版本 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- |')
    scan.vulnerable.forEach((item, index) => {
      const fixes = depFixList(item)
      const epssTop = topEpss(item.vulns)
      const fixText = fixes.length > 0 ? fixes.slice(0, 3).join(' / ') + (fixes.length > 3 ? ' 等' : '') : '—'
      lines.push(
        `| ${index + 1} | \`${item.package}@${item.version}\` | ${item.severity} | ${item.vulns.length} | ${
          item.vulns.filter((vuln) => vuln.inKev).length
        } | ${epssTop >= 0 ? epssTop.toFixed(3) : '—'} | ${mdCell(fixText, 80)} |`,
      )
    })
    lines.push('')

    lines.push('## 漏洞明细', '')
    scan.vulnerable.forEach((item, index) => {
      const fixes = depFixList(item)
      lines.push(`### ${index + 1}. ${item.package}@${item.version}`, '')
      lines.push(`- 生态：${item.ecosystem}；最高严重度：${item.severity}；漏洞 ${item.vulns.length} 条（KEV ${item.vulns.filter((vuln) => vuln.inKev).length} 条）`)
      lines.push(`- 建议升级到：${fixes.length > 0 ? fixes.slice(0, 3).join(' / ') + (fixes.length > 3 ? ' 等' : '') : '暂无修复版本，需评估替代方案或缓解措施'}`)
      if (Array.isArray(item.parents) && item.parents.length > 0) {
        lines.push(
          `- 引入方（反查自 lockfile）：${item.parents
            .slice(0, 10)
            .map((name) => mdCell(name, 80))
            .join('、')}${item.parents.length > 10 ? ` 等 ${item.parents.length} 个` : ''}`,
        )
      }
      if (Array.isArray(item.commands) && item.commands.length > 0) {
        lines.push(`- 建议命令：${item.commands.map((cmd) => `\`${cmd}\``).join(' / ')}`)
      }
      if (item.overrideTemplate) {
        lines.push('- 依赖覆盖片段（仅供参考，不会自动写入文件）：', '', '```json', item.overrideTemplate, '```')
      }
      lines.push('')
      lines.push('| 编号 | CVE | 严重度 | CVSS | EPSS | KEV | 修复版本 | 摘要 |')
      lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |')
      for (const vuln of item.vulns) {
        lines.push(
          `| ${mdCell(vuln.id, 40)} | ${mdCell(vuln.cves.join(' ') || '—', 60)} | ${vuln.severity} | ${mdCell(
            vuln.score || '—',
            60,
          )} | ${vuln.epss || '—'} | ${vuln.inKev ? '是' : '否'} | ${mdCell(
            vuln.fixed.length > 0 ? vuln.fixed.slice(0, 3).join(' / ') + (vuln.fixed.length > 3 ? ' 等' : '') : '—',
            60,
          )} | ${mdCell(vuln.summary, 140)} |`,
        )
      }
      lines.push('')
    })
  } else {
    lines.push('## 扫描结果', '', '未发现公开已知漏洞（仅代表 OSV 暂无记录，不等于绝对安全）。', '')
  }

  if (scan.clean.length > 0) {
    lines.push('## 未发现已知漏洞的依赖', '')
    for (const dep of scan.clean) lines.push(`- \`${dep}\``)
    lines.push('')
  }

  if (scan.skipped.length > 0) {
    lines.push('## 跳过的条目', '')
    for (const item of scan.skipped) lines.push(`- ${mdCell(item, 140)}`)
    lines.push('')
  }

  if (scan.failed.length > 0) {
    lines.push('## 查询失败的依赖', '')
    for (const item of scan.failed) lines.push(`- ${mdCell(item, 160)}`)
    lines.push('')
  }

  const localDeps = Array.isArray(meta.localDeps) ? meta.localDeps : []
  if (localDeps.length > 0) {
    lines.push('## 本地 / 工作区包（未查询 OSV）', '')
    for (const item of localDeps) lines.push(`- \`${mdCell(item, 140)}\``)
    lines.push('')
  }

  const rangeDeps = Array.isArray(meta.rangeDeps) ? meta.rangeDeps : []
  if (rangeDeps.length > 0) {
    lines.push('## 范围声明（按下界版本查询）', '')
    for (const item of rangeDeps) lines.push(`- ${mdCell(item, 160)}`)
    lines.push('')
  }

  if (meta.suggestion) {
    lines.push('## 提示', '', `- ${mdCell(meta.suggestion, 200)}`, '')
  }

  lines.push('## 说明与边界', '')
  lines.push('- 数据来源：OSV（漏洞与修复版本）、FIRST EPSS（利用概率）、CISA KEV（已被真实利用清单），均为公开数据。')
  if (isLockKind(scan.kind)) {
    lines.push('- 本次扫描对象是 lockfile，解析的是实际安装的精确版本，已覆盖直接依赖与传递依赖；结果仍以包管理器实际安装的依赖树为准。')
    if (meta.direct === null) {
      lines.push('- 该 lockfile 不含根依赖清单或无法可靠区分直接/传递依赖，因此只标注「含传递依赖」，不伪造直接依赖数量。')
    }
    lines.push('- 命中项的「引入方 / 建议命令 / 依赖覆盖片段」由本地 lockfile 反查与规则生成，仅供参考；本工具不会修改或重写任何 lockfile，请由对应包管理器执行升级。')
  } else {
    lines.push('- 清单中 `^`、`~`、`=` 前缀与 `>=`、`>` 范围声明均按下界精确版本查询；本次结果对应清单声明版本，不一定等于实际安装解析出的版本。`*`、`latest`、`x` 等无法定位实际版本的声明列入跳过项；`workspace:`、`link:`、`file:` 等本地包不查询 OSV。若存在 package-lock.json / pnpm-lock.yaml / yarn.lock，请优先扫描 lockfile 以覆盖传递依赖。')
  }
  lines.push('- 本报告只做漏洞情报汇总，不扫描任何网络目标、不验证利用；未命中不代表绝对安全。')
  lines.push('')

  return lines.join('\n')
}

export const vulnReportTool = {
  name: 'vuln_report',
  description:
    '扫描依赖清单或 lockfile（package.json、package-lock.json / npm-shrinkwrap.json、pnpm-lock.yaml、yarn.lock、Cargo.lock、go.mod、requirements.txt）并生成一份 Markdown 漏洞报告文件：包含修复顺序总览表、逐条漏洞明细（CVE/GHSA、严重度、CVSS、EPSS、KEV、修复版本）、未命中依赖、跳过项与免责声明，返回报告文件路径。扫描 lockfile 时覆盖直接与传递依赖，并对命中项给出引入方、对应包管理器的升级命令与依赖覆盖片段（只读）；扫描 package.json 时说明范围声明（>=、>）按下界查询、无法定位的版本列入跳过项，并提示同目录可改扫的 lockfile。当用户想要导出/保存/生成漏洞报告、要发给同事或留档时调用。只写入 .md 文件，默认写到清单所在目录。',
  parameters: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: '依赖清单文件路径，支持相对当前工作目录的相对路径或绝对路径',
      },
      output: {
        type: 'string',
        description: '可选。报告输出路径（需以 .md 结尾）；省略时在清单所在目录生成 vuln-report-YYYYMMDD-HHmmss.md',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        reportPath: { type: 'string' },
        manifest: { type: 'string' },
        scanned: { type: 'number' },
        vulnerableCount: { type: 'number' },
        vulnCount: { type: 'number' },
        kevCount: { type: 'number' },
        skippedCount: { type: 'number' },
        failedCount: { type: 'number' },
      },
      required: [
        'text',
        'reportPath',
        'manifest',
        'scanned',
        'vulnerableCount',
        'vulnCount',
        'kevCount',
        'skippedCount',
        'failedCount',
      ],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'vuln-report',
      reportPath: value.reportPath,
      vulnerableCount: value.vulnerableCount,
      vulnCount: value.vulnCount,
      kevCount: value.kevCount,
    }),
  },
  async execute(args, exec) {
    const outputRaw = String(args?.output ?? '').trim()
    const scan = await runScan(args?.path, exec?.signal)
    const reportPath = outputRaw
      ? resolve(outputRaw)
      : join(dirname(scan.manifest), `vuln-report-${stampOf()}.md`)
    if (!/\.(md|markdown)$/i.test(reportPath)) {
      throw new Error('报告输出路径需要以 .md 结尾')
    }
    const markdown = buildMarkdown(scan)
    try {
      await mkdir(dirname(reportPath), { recursive: true })
      await writeFile(reportPath, markdown, 'utf8')
    } catch (error) {
      throw new Error(`写入报告失败：${reportPath}（${error?.code ?? error?.message ?? error}）`)
    }
    const vulnCount = scan.vulnerable.reduce((sum, item) => sum + item.vulns.length, 0)
    const kevCount = scan.vulnerable.reduce(
      (sum, item) => sum + item.vulns.filter((vuln) => vuln.inKev).length,
      0,
    )
    const text =
      `已生成漏洞报告：${reportPath}（命中 ${scan.vulnerable.length} 个依赖，共 ${vulnCount} 条漏洞` +
      (kevCount > 0 ? `，其中 ${kevCount} 条在 CISA KEV` : '') +
      `；跳过 ${scan.skipped.length} 条，未命中 ${scan.clean.length} 个依赖）。` +
      (scan.vulnerable.length > 0
        ? `修复顺序：${scan.vulnerable.map((item) => `${item.package}@${item.version}（${item.severity}）`).join(' → ')}。`
        : '')
    return {
      text,
      reportPath,
      manifest: scan.manifest,
      scanned: scan.scanned,
      vulnerableCount: scan.vulnerable.length,
      vulnCount,
      kevCount,
      skippedCount: scan.skipped.length,
      failedCount: scan.failed.length,
    }
  },
}

// ---------- 修复方案与执行（vuln_fix） ----------

function parseSemver(value) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(String(value ?? '').trim())
  if (!match) return null
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]), pre: match[4] ?? '' }
}

function compareSemver(a, b) {
  const pa = typeof a === 'string' ? parseSemver(a) : a
  const pb = typeof b === 'string' ? parseSemver(b) : b
  if (!pa || !pb) return 0
  return (
    pa.major - pb.major ||
    pa.minor - pb.minor ||
    pa.patch - pb.patch ||
    (pa.pre === pb.pre ? 0 : pa.pre === '' ? 1 : pb.pre === '' ? -1 : pa.pre.localeCompare(pb.pre))
  )
}

function formatSemver(v) {
  return `${v.major}.${v.minor}.${v.patch}${v.pre ? `-${v.pre}` : ''}`
}

function isBreakingUpgrade(current, target) {
  const cur = parseSemver(current)
  const tgt = parseSemver(target)
  if (!cur || !tgt) return false
  if (tgt.major !== cur.major) return true
  if (cur.major === 0 && tgt.minor !== cur.minor) return true
  return false
}

/** 在候选版本上复查 OSV，若仍有漏洞则继续抬升，直到清零或没有更高修复版本。 */
async function computeFixTarget(item, signal) {
  let vulns = item.vulns
  let target = ''
  for (let round = 0; round < 6; round += 1) {
    const base = target || item.version
    const picks = []
    for (const vuln of vulns) {
      const candidates = vuln.fixed
        .map((fix) => parseSemver(fix))
        .filter((parsed) => parsed && compareSemver(parsed, base) > 0)
        .sort(compareSemver)
      picks.push(candidates[0] ?? null)
    }
    if (picks.length === 0 || picks.some((pick) => pick === null)) {
      return { target, verified: false }
    }
    const winner = picks.reduce((max, cur) => (compareSemver(cur, max) > 0 ? cur : max), picks[0])
    const nextTarget = formatSemver(winner)
    if (target && compareSemver(nextTarget, target) <= 0) return { target, verified: false }
    target = nextTarget
    let check
    try {
      check = await queryOsvVulns(item.ecosystem, item.package, target, signal)
    } catch {
      return { target, verified: false }
    }
    if (check.length === 0) return { target, verified: true }
    vulns = check
  }
  return { target, verified: false }
}

/** 为每个存在漏洞的依赖计算“能清掉全部漏洞的最低目标版本”与等效命令。 */
async function buildFixPlan(scan, signal) {
  const outcomes = await mapLimit(scan.vulnerable, QUERY_CONCURRENCY, async (item) => ({
    item,
    computed: await computeFixTarget(item, signal),
  }))
  const plan = []
  const manual = []
  for (const { item, computed } of outcomes) {
    if (computed.target) {
      const breaking = isBreakingUpgrade(item.version, computed.target)
      const command =
        item.ecosystem === 'npm'
          ? `npm install ${item.package}@${computed.target}`
          : `pip install -U ${item.package}==${computed.target}`
      plan.push({
        package: item.package,
        current: item.version,
        target: computed.target,
        breaking,
        fixable: true,
        verified: computed.verified,
        vulns: item.vulns.length,
        command,
      })
    } else {
      manual.push(
        `${item.package}@${item.version}（${item.vulns.length} 条漏洞，OSV 未给出高于当前版本的修复版本，需手动评估替代方案或缓解措施）`,
      )
      plan.push({
        package: item.package,
        current: item.version,
        target: '',
        breaking: false,
        fixable: false,
        verified: false,
        vulns: item.vulns.length,
        command: '',
      })
    }
  }
  return { plan, manual }
}

async function rewritePackageJson(file, plan) {
  const raw = await readFile(file, 'utf8')
  const data = JSON.parse(raw)
  const indentMatch = /\n([ \t]+)"/.exec(raw)
  const indent = indentMatch ? indentMatch[1] : 2
  const targets = new Map(plan.filter((item) => item.fixable).map((item) => [item.package.toLowerCase(), item]))
  let changed = false
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    const group = data?.[field]
    if (!group || typeof group !== 'object') continue
    for (const key of Object.keys(group)) {
      const entry = targets.get(key.toLowerCase())
      if (!entry) continue
      const currentSpec = String(group[key])
      const specMatch = /^([\^~=]?)(?:v?)(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(currentSpec.trim())
      const prefix = specMatch ? specMatch[1] : ''
      const nextSpec = `${prefix}${entry.target}`
      if (nextSpec !== currentSpec) {
        group[key] = nextSpec
        changed = true
      }
    }
  }
  if (changed) {
    await writeFile(file, `${JSON.stringify(data, null, indent)}\n`, 'utf8')
  }
  return changed
}

async function rewriteRequirements(file, plan) {
  const raw = await readFile(file, 'utf8')
  const targets = new Map(plan.filter((item) => item.fixable).map((item) => [item.package.toLowerCase(), item]))
  let changed = false
  const out = raw.split(/\r?\n/).map((line) => {
    const match = /^(\s*)([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(===?)\s*([0-9][0-9A-Za-z.+!-]*)(\s*(?:#.*)?)$/.exec(line)
    if (!match) return line
    const entry = targets.get(match[2].toLowerCase())
    if (!entry || entry.target === match[5]) return line
    changed = true
    return `${match[1]}${match[2]}${match[3] ?? ''}${match[4]}${entry.target}${match[6] ?? ''}`
  })
  if (changed) {
    await writeFile(file, out.join('\n'), 'utf8')
  }
  return changed
}

function tailText(text, max = 300) {
  const oneLine = String(text ?? '').replace(/\s+/g, ' ').trim()
  return oneLine.length > max ? `…${oneLine.slice(-max)}` : oneLine
}

async function runNpmInstall(cwd) {
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm'
  try {
    const { stdout, stderr } = await execFileAsync(npmCmd, ['install', '--no-audit', '--no-fund'], {
      cwd,
      timeout: 240000,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
      shell: process.platform === 'win32',
    })
    return { ok: true, note: tailText(stderr || stdout, 200) }
  } catch (error) {
    const detail = error?.stderr || error?.stdout || error?.message || String(error)
    return { ok: false, note: tailText(detail, 400) }
  }
}

export const vulnFixTool = {
  name: 'vuln_fix',
  description:
    '为依赖清单生成漏洞修复方案，并在用户明确确认后执行修复。默认 apply=false 为 dry-run：只扫描并返回修复计划（每个依赖从什么版本升到什么版本、是否跨大版本、将执行的命令），不修改任何文件。只有用户明确同意方案后，才可传 apply=true：先备份清单（.bak 时间戳文件），再修改 package.json 或 requirements*.txt 的版本声明，并在 install=true 时对 package.json 所在目录执行 npm install；随后自动复扫对比漏洞数。不支持直接改 lockfile（package-lock.json、npm-shrinkwrap.json、pnpm-lock.yaml、yarn.lock、Cargo.lock、go.mod 由对应包管理器维护；请先用 vuln_scan_manifest 查看引入方与升级命令，再用 npm audit fix / pnpm update / yarn up / cargo update / go get 升级）。不允许在未确认时直接 apply。',
  parameters: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: '依赖清单文件路径（package.json 或 requirements*.txt），支持相对或绝对路径',
      },
      apply: {
        type: 'boolean',
        description: '是否应用修复。默认 false（dry-run，只输出方案和命令）。仅在用户明确确认方案后设为 true',
      },
      install: {
        type: 'boolean',
        description: '是否在修改 package.json 后执行 npm install（仅 npm 且 apply=true 时有效，默认 false）。会自动生成/更新 lockfile',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        mode: { type: 'string' },
        manifest: { type: 'string' },
        kind: { type: 'string' },
        plan: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            properties: {
              package: { type: 'string' },
              current: { type: 'string' },
              target: { type: 'string' },
              breaking: { type: 'boolean' },
              fixable: { type: 'boolean' },
              verified: { type: 'boolean' },
              vulns: { type: 'number' },
              command: { type: 'string' },
            },
            required: ['package', 'current', 'target', 'breaking', 'fixable', 'verified', 'vulns', 'command'],
          },
        },
        manual: { type: 'array', items: { type: 'string' } },
        commands: { type: 'array', items: { type: 'string' } },
        applied: { type: 'boolean' },
        backupPath: { type: 'string' },
        installRan: { type: 'boolean' },
        installOk: { type: 'boolean' },
        installNote: { type: 'string' },
        rechecked: { type: 'boolean' },
        beforeVulnerable: { type: 'number' },
        beforeVulnCount: { type: 'number' },
        afterVulnerable: { type: 'number' },
        afterVulnCount: { type: 'number' },
        remaining: { type: 'array', items: { type: 'string' } },
      },
      required: [
        'text',
        'mode',
        'manifest',
        'kind',
        'plan',
        'manual',
        'commands',
        'applied',
        'backupPath',
        'installRan',
        'installOk',
        'installNote',
        'rechecked',
        'beforeVulnerable',
        'beforeVulnCount',
        'afterVulnerable',
        'afterVulnCount',
        'remaining',
      ],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'vuln-fix',
      mode: value.mode,
      manifest: value.manifest,
      beforeVulnerable: value.beforeVulnerable,
      afterVulnerable: value.afterVulnerable,
      applied: value.applied,
    }),
  },
  async execute(args, exec) {
    const rawPath = String(args?.path ?? '').trim()
    const apply = args?.apply === true
    const install = args?.install === true
    if (!rawPath) {
      throw new Error('vuln_fix 需要 path 参数（依赖清单文件的路径）')
    }
    if (install && !apply) {
      throw new Error('install=true 必须与 apply=true 一起使用：请先用默认 dry-run 生成方案并请用户确认')
    }
    const manifest = resolve(rawPath)
    const kind = detectManifestKind(manifest)
    if (!kind) {
      throw new Error(
        '暂不支持的清单格式：目前支持 package.json、requirements*.txt（lockfile 请用 vuln_scan_manifest 扫描）',
      )
    }
    if (isLockKind(kind)) {
      const hint =
        {
          'npm-lock':
            '请对同目录的 package.json 执行修复并运行 npm install，或在该目录运行 npm audit fix，由 npm 生成新的 lockfile',
          'pnpm-lock':
            '请对同目录的 package.json 执行修复并运行 pnpm install，或运行 pnpm update <包名>（可用 pnpm why <包名> 查看引入路径），由 pnpm 生成新的 lockfile',
          'yarn-lock':
            '请对同目录的 package.json 执行修复并运行 yarn install，或运行 yarn up <包名>（Yarn 2+）/ yarn upgrade <包名>（Yarn 1），由 yarn 生成新的 lockfile',
          'cargo-lock':
            '请在 Cargo 项目运行 cargo update -p <包名>（或修改 Cargo.toml 后 cargo update），由 cargo 生成新的 Cargo.lock',
          'go-mod':
            '请在 Go 模块目录运行 go get <模块路径>@<修复版本> 后执行 go mod tidy，由 go 命令更新 go.mod / go.sum',
        }[kind] ?? '请由对应的包管理器执行升级'
      throw new Error(`vuln_fix 不能直接修改 lockfile：${hint}`)
    }
    const scan = await runScan(manifest, exec?.signal)
    const { plan, manual } = await buildFixPlan(scan, exec?.signal)
    const beforeVulnerable = scan.vulnerable.length
    const beforeVulnCount = scan.vulnerable.reduce((sum, item) => sum + item.vulns.length, 0)
    const dir = dirname(manifest)
    // 显式白名单：只有 package.json 与 requirements*.txt 走改写分支，其余类型一律拒绝，绝不落入任何改写函数
    const writeMode = kind === 'npm-package' ? 'package-json' : kind === 'requirements-txt' ? 'requirements' : null
    if (!writeMode) {
      throw new Error(`vuln_fix 不支持改写该类型的清单：${kind}（仅支持 package.json 与 requirements*.txt）`)
    }
    const commands =
      writeMode === 'package-json'
        ? [`cd "${dir}"`, 'npm install --no-audit --no-fund']
        : [`cd "${dir}"`, `pip install -r ${basename(manifest)}`]

    let applied = false
    let backupPath = ''
    let installRan = false
    let installOk = false
    let installNote = ''
    if (apply && plan.some((item) => item.fixable)) {
      backupPath = `${manifest}.bak-${stampOf()}`
      await copyFile(manifest, backupPath)
      const changed =
        writeMode === 'package-json' ? await rewritePackageJson(manifest, plan) : await rewriteRequirements(manifest, plan)
      applied = changed
      if (changed && writeMode === 'package-json' && install) {
        installRan = true
        const result = await runNpmInstall(dir)
        installOk = result.ok
        installNote = result.note
      }
    }

    let rechecked = false
    let afterVulnerable = beforeVulnerable
    let afterVulnCount = beforeVulnCount
    let remaining = []
    if (applied) {
      const rescan = await runScan(manifest, exec?.signal)
      rechecked = true
      afterVulnerable = rescan.vulnerable.length
      afterVulnCount = rescan.vulnerable.reduce((sum, item) => sum + item.vulns.length, 0)
      remaining = rescan.vulnerable.map(
        (item) => `${item.package}@${item.version}（${item.vulns.length} 条，最高 ${item.severity}）`,
      )
    }

    const fixable = plan.filter((item) => item.fixable)
    let text
    if (!apply) {
      if (beforeVulnerable === 0) {
        text = `修复方案（dry-run）：${manifest} 未发现需要修复的已知漏洞依赖，无需操作。`
      } else {
        const lines = fixable.map(
          (item) =>
            `${item.package} ${item.current} → ${item.target}（${item.vulns} 条${item.breaking ? '，跨大版本需回归测试' : ''}${
              item.verified ? '' : '，升级后可能仍有残留漏洞'
            }）`,
        )
        text =
          `修复方案（dry-run，尚未修改任何文件）：${manifest} 共 ${beforeVulnerable} 个依赖存在已知漏洞（${beforeVulnCount} 条），` +
          `其中 ${fixable.length} 个可自动升级。计划：${lines.join('；')}。` +
          (manual.length > 0 ? `需手动处理：${manual.join('；')}。` : '') +
          `确认后将备份清单为 .bak 并修改 ${basename(manifest)}，npm 项目还可执行 npm install（${commands[commands.length - 1]}），随后自动复扫。` +
          `请用户确认后再调用 vuln_fix 并传 apply=true。`
      }
    } else if (!applied) {
      text =
        beforeVulnerable === 0
          ? `未执行修复：${manifest} 当前没有可自动修复的已知漏洞。`
          : `未执行修复：没有可自动升级的依赖（见 manual 列表），请手动评估。`
    } else {
      const installText = installRan
        ? installOk
          ? '已执行 npm install 成功'
          : `npm install 失败（${installNote}）`
        : kind === 'npm-package'
          ? '未执行安装（install=false），请稍后在清单目录运行 npm install'
          : `未执行安装，请稍后在清单目录运行 pip install -r ${basename(manifest)}`
      const resultText =
        afterVulnerable === 0
          ? `复扫结果：漏洞依赖 ${beforeVulnerable} → 0，漏洞条数 ${beforeVulnCount} → 0，已清零。`
          : `复扫结果：漏洞依赖 ${beforeVulnerable} → ${afterVulnerable}，漏洞条数 ${beforeVulnCount} → ${afterVulnCount}，仍剩：${remaining.join('；')}。`
      text = `已应用修复：修改 ${basename(manifest)}（备份：${backupPath}）；${installText}；${resultText}`
    }

    return {
      text,
      mode: apply ? 'applied' : 'dry-run',
      manifest,
      kind,
      plan,
      manual,
      commands,
      applied,
      backupPath,
      installRan,
      installOk,
      installNote,
      rechecked,
      beforeVulnerable,
      beforeVulnCount,
      afterVulnerable,
      afterVulnCount,
      remaining,
    }
  },
}

// ---------- 授权资产扫描（asset_scan） ----------
// 边界：只做 TCP 连通性、TLS 证书与 HTTP HEAD 响应头/服务横幅等非侵入式指纹；
// 不验证或利用漏洞、不发送攻击载荷、不尝试登录、不做目录爆破或压力测试。

const ASSET_DEFAULT_PORTS = [80, 443, 22, 8080, 8443]
const TLS_PORTS = new Set([443, 8443, 9443])
const ASSET_MAX_HOSTS = 64
const ASSET_MAX_PORTS = 24
const ASSET_MAX_CHECKS = 1200
const ASSET_CONCURRENCY = 8
const ASSET_TIMEOUT_MS = 1500
const ASSET_HTTP_TIMEOUT_MS = 1200
const ASSET_MAX_RESOLVE = 4
const ASSET_LEGACY_TLS_PROBES = 2
// 只有锁定版本并显式 SECLEVEL=0 时，OpenSSL 3.x 客户端才会真正发出 TLS 1.0/1.1 握手
const TLS_LEGACY_CIPHERS = 'ALL:eNULL@SECLEVEL=0'
const ASSET_DEEP_PROBE_PORTS = new Set([2375, 2376, 6379, 9200, 11211, 27017])
const ASSET_MAX_DEEP_PROBES = 20
const LOCAL_LISTENERS_PS1 = fileURLToPath(new URL('./scripts/local-listeners.ps1', import.meta.url))

function isLikelyTlsPort(port) {
  return TLS_PORTS.has(port) || port === 443 || port === 8443 || port === 9443
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
}

function intToIpv4(value) {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.')
}

function expandCidr(cidr) {
  const [ip, prefixRaw] = cidr.split('/')
  const base = ipv4ToInt(ip)
  const prefix = Number(prefixRaw)
  if (base === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error(`IPv4 CIDR 格式无效：${cidr}`)
  }
  const size = 2 ** (32 - prefix)
  if (size > ASSET_MAX_HOSTS + 2) {
    throw new Error(`目标数量超限：网段 ${cidr} 包含 ${size} 个地址，单次扫描最多 ${ASSET_MAX_HOSTS} 个目标，请拆分为更小的网段`)
  }
  let start = base
  let end = base + size - 1
  if (prefix <= 30) {
    start += 1
    end -= 1
  }
  const out = []
  for (let value = start; value <= end; value += 1) out.push(intToIpv4(value))
  return out
}

function disallowedReason(ip) {
  const family = net.isIP(ip)
  if (family === 4) {
    if (ip === '0.0.0.0') return '未指定地址'
    if (ip === '255.255.255.255') return '广播地址'
    if (ip.startsWith('169.254.')) return '链路本地/云元数据地址'
    const first = Number(ip.split('.')[0])
    if (first >= 224) return '组播或保留地址'
    return null
  }
  if (family === 6) {
    const norm = ip.toLowerCase()
    if (norm === '::') return '未指定地址'
    if (norm.startsWith('ff')) return '组播地址'
    if (norm === 'fe80::' || norm.startsWith('fe80:')) return '链路本地地址'
    return null
  }
  return '不是有效 IP 地址'
}

export function isPublicIp(ip) {
  const family = net.isIP(ip)
  if (family === 4) {
    const [a, b] = ip.split('.').map(Number)
    if (a === 0 || a === 10 || a === 127) return false
    if (a === 172 && b >= 16 && b <= 31) return false
    if (a === 192 && b === 168) return false
    if (a === 169 && b === 254) return false
    if (a === 100 && b >= 64 && b <= 127) return false
    return true
  }
  if (family === 6) {
    const norm = ip.toLowerCase()
    if (norm === '::1' || norm.startsWith('fc') || norm.startsWith('fd') || norm.startsWith('fe80')) return false
    return true
  }
  return true
}

function normalizeAssetPorts(input) {
  const raw = input === undefined ? ASSET_DEFAULT_PORTS : input
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error('ports 需要是非空数组，例如 [80, 443]')
  }
  const ports = [...new Set(raw.map((value) => Number(value)))]
  for (const port of ports) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`端口无效：${port}`)
  }
  if (ports.length > ASSET_MAX_PORTS) {
    throw new Error(`单个目标的端口数量超限（最多 ${ASSET_MAX_PORTS} 个）：${ports.length}`)
  }
  return ports.sort((a, b) => a - b)
}

/** 构造“公网目标未授权”的范围缺口记录（只做本地计算，不发起任何网络请求）。 */
function publicScopeGap(name, target, address) {
  return {
    name,
    target,
    address,
    reason: 'public-not-authorized',
    level: 'high',
    title: `范围缺口：公网地址 ${address} 未扫描`,
    detail:
      `目标 ${name}（${target}）为公网地址 ${address}，因授权清单未允许扫描公网目标而未扫描。` +
      `若该地址确在公网，其上开放的所有端口（尤其是 VNC/RDP、数据库、缓存、Docker API 等远程管理或数据服务）应视为公网直接暴露（紧急）；` +
      `请确认授权范围覆盖该地址后，在对应资产上设置 "allowPublic": true（或在清单级设置 "allowPublicTargets": true）并重新扫描。`,
  }
}

/** 校验授权范围清单并展开目标（纯计算，不发起任何网络请求）。skipTimeCheck 仅用于只读的资产清单导出。 */
export function parseScopeData(data, now = new Date(), options = {}) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error('授权范围文件必须是 JSON 对象')
  }
  const text = (key) => String(data[key] ?? '').trim()
  const scope = text('scope') || '未命名授权范围'
  const authorizedBy = text('authorizedBy')
  const authorizationRef = text('authorizationRef')
  if (!authorizedBy) throw new Error('授权范围缺少 authorizedBy（授权人/授权部门）')
  if (!authorizationRef) throw new Error('授权范围缺少 authorizationRef（授权编号/工单号）')
  const validFrom = text('validFrom')
  const validUntil = text('validUntil')
  for (const [label, value] of [
    ['validFrom', validFrom],
    ['validUntil', validUntil],
  ]) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || Number.isNaN(Date.parse(`${value}T00:00:00`))) {
      throw new Error(`授权范围 ${label} 需要 YYYY-MM-DD 格式`)
    }
  }
  const fromMs = Date.parse(`${validFrom}T00:00:00`)
  const untilMs = Date.parse(`${validUntil}T23:59:59.999`)
  if (untilMs < fromMs) throw new Error('授权有效期无效：validUntil 早于 validFrom')
  if (!options.skipTimeCheck && (now.getTime() < fromMs || now.getTime() > untilMs)) {
    throw new Error(`当前时间不在授权有效期 ${validFrom} ~ ${validUntil} 内，拒绝执行`)
  }
  const allowPublicTargets = data.allowPublicTargets === true
  const allowLocalSurface = data.allowLocalSurface === true
  const scopeListenersPath = String(data.localListenersPath ?? '').trim()
  const legacyTlsEstimate = options.legacyTlsProbe !== false
  const deepProbeEstimate = options.deepProbe === true
  const checkCost = (ports) =>
    ports.reduce(
      (sum, port) =>
        sum +
        1 +
        (legacyTlsEstimate && isLikelyTlsPort(port) ? ASSET_LEGACY_TLS_PROBES : 0) +
        (deepProbeEstimate && ASSET_DEEP_PROBE_PORTS.has(port) ? 1 : 0),
      0,
    )
  const rawAssets = Array.isArray(data.assets) ? data.assets : []
  if (rawAssets.length === 0) throw new Error('授权范围里的 assets 为空，没有可扫描目标')

  const assets = []
  const scopeGaps = []
  const warnings = []
  let publicCount = 0
  let plannedHosts = 0
  let plannedChecks = 0
  for (const item of rawAssets) {
    if (!item || typeof item !== 'object' || typeof item.target !== 'string' || !item.target.trim()) {
      throw new Error('assets 中每一项都需要非空的 target 字段')
    }
    const target = item.target.trim()
    const name = String(item.name ?? '').trim() || target
    const ports = normalizeAssetPorts(item.ports)
    // 公网放行支持资产级 allowPublic（最小授权）与清单级 allowPublicTargets 两种方式
    const assetAllowPublic = allowPublicTargets || item.allowPublic === true
    // 本机监听面归属必须是显式开关：资产级 localSurface 或清单级 allowLocalSurface
    const assetLocalSurface = allowLocalSurface || item.localSurface === true
    const assetListenersPath = String(item.localListenersPath ?? scopeListenersPath ?? '').trim()
    const entries = []
    if (target.includes('/')) {
      if (net.isIP(target.split('/')[0]) !== 4) throw new Error(`仅支持 IPv4 CIDR：${target}`)
      for (const ip of expandCidr(target)) entries.push({ address: ip, kind: 'ip' })
    } else if (net.isIP(target) === 4 || net.isIP(target) === 6) {
      entries.push({ address: target, kind: 'ip' })
    } else if (/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(target) && target.includes('.')) {
      entries.push({ address: '', kind: 'hostname' })
    } else {
      throw new Error(`无法识别的目标（需要 IP、IPv4 CIDR 或域名）：${target}`)
    }
    for (const entry of entries) {
      if (entry.kind === 'ip') {
        const blocked = disallowedReason(entry.address)
        if (blocked) throw new Error(`禁止扫描 ${entry.address}（${blocked}）`)
        if (isPublicIp(entry.address)) {
          if (!assetAllowPublic) {
            // 不再让单个公网目标拖垮整份清单或静默跳过：列入范围缺口，其余授权目标照常扫描
            scopeGaps.push(publicScopeGap(name, target, entry.address))
            continue
          }
          publicCount += 1
          plannedHosts += 1
          plannedChecks += checkCost(ports)
          assets.push({
            name,
            target,
            address: entry.address,
            kind: entry.kind,
            ports,
            isPublic: true,
            allowPublic: true,
            localSurface: assetLocalSurface,
            localListenersPath: assetListenersPath,
          })
          continue
        }
      }
      plannedHosts += 1
      plannedChecks += checkCost(ports)
      assets.push({
        name,
        target,
        address: entry.address,
        kind: entry.kind,
        ports,
        isPublic: false,
        allowPublic: assetAllowPublic,
        localSurface: assetLocalSurface,
        localListenersPath: assetListenersPath,
      })
    }
  }
  if (plannedHosts > ASSET_MAX_HOSTS) {
    throw new Error(`计划扫描目标数量超限：${plannedHosts} 个，单次最多 ${ASSET_MAX_HOSTS} 个`)
  }
  if (plannedChecks > ASSET_MAX_CHECKS) {
    throw new Error(`计划连接次数超限：${plannedChecks} 次，单次最多 ${ASSET_MAX_CHECKS} 次`)
  }
  if (publicCount > 0) {
    warnings.push(
      `包含 ${publicCount} 个公网地址目标（已授权扫描）：公网直接暴露的服务/旧 TLS 等风险等级将上调（最高为紧急），请确认授权范围覆盖它们`,
    )
  }
  if (scopeGaps.length > 0) {
    const preview = scopeGaps
      .slice(0, 4)
      .map((gap) => `${gap.address || gap.target}`)
      .join('、')
    warnings.push(
      `范围缺口：${scopeGaps.length} 个公网地址目标未授权未扫描（${preview}${scopeGaps.length > 4 ? ' 等' : ''}）；确认授权后在该资产上设置 "allowPublic": true 或清单级 "allowPublicTargets": true 并重新扫描`,
    )
  }
  const localSurfaceRequested = assets.some((asset) => asset.localSurface === true)
  if (localSurfaceRequested && options.forScan === true) {
    warnings.push(
      '已启用本机监听面归属（localSurface）：会读取本机监听端口与进程信息，用于端口→进程归属与漏扫覆盖对比；不会扫描清单外的端口',
    )
  }
  return {
    scope,
    authorizedBy,
    authorizationRef,
    validFrom,
    validUntil,
    allowPublicTargets,
    allowLocalSurface,
    localSurfaceRequested,
    localListenersPath: scopeListenersPath,
    legacyTlsProbe: legacyTlsEstimate,
    deepProbe: deepProbeEstimate,
    assets,
    scopeGaps,
    warnings,
    plannedHosts,
    plannedChecks,
  }
}

function tcpConnect(host, port, timeoutMs) {
  return new Promise((resolvePromise) => {
    const socket = net.connect({ host, port })
    let settled = false
    const finish = (ok) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolvePromise({ ok })
    }
    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finish(true))
    socket.once('timeout', () => finish(false))
    socket.once('error', () => finish(false))
  })
}

function cleanBanner(text) {
  const line = String(text ?? '')
    .split(/\r?\n/)
    .map((item) => item.replace(/[^\x20-\x7e]/g, '').trim())
    .find((item) => item.length > 0)
  return line ? line.slice(0, 120) : ''
}

function parseHttpHead(buffer) {
  const text = buffer.toString('utf8')
  if (!/^HTTP\/\d(\.\d)?\s/.test(text)) return null
  const head = text.split(/\r?\n\r?\n/)[0]
  const lines = head.split(/\r?\n/)
  const statusMatch = /^HTTP\/\d(\.\d)?\s+(\d{3})\s*(.*)$/.exec(lines[0])
  const headers = {}
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(':')
    if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim()
  }
  return {
    status: statusMatch ? Number(statusMatch[2]) : 0,
    server: headers.server ?? '',
    poweredBy: headers['x-powered-by'] ?? '',
    runtime: headers['x-runtime'] ?? '',
    generator: headers['x-generator'] ?? '',
    aspNet: [headers['x-aspnetmvc-version'], headers['x-aspnet-version']].filter(Boolean).join(' / '),
    jenkins: headers['x-jenkins'] ?? '',
    headers: {
      hsts: headers['strict-transport-security'] ?? '',
      csp: headers['content-security-policy'] ?? '',
      cspReportOnly: headers['content-security-policy-report-only'] ?? '',
      xFrameOptions: headers['x-frame-options'] ?? '',
      xContentTypeOptions: headers['x-content-type-options'] ?? '',
      referrerPolicy: headers['referrer-policy'] ?? '',
      permissionsPolicy: headers['permissions-policy'] ?? '',
      apiVersion: headers['api-version'] ?? '',
      elasticProduct: headers['x-elastic-product'] ?? '',
    },
  }
}

/** 建立一个连接并发送 HEAD /，取回 TLS 证书、HTTP 响应头，非 HTTP 服务则取首行横幅。sni 为域名目标的原始主机名。 */
function httpFingerprint(host, port, useTls, sni = '', tlsOverrides = null) {
  return new Promise((resolvePromise) => {
    let settled = false
    let connected = false
    let tlsInfo = null
    const chunks = []
    // 只读取对端证书与协商参数做资产盘点、不发送敏感数据，因此故意不校验证书链
    // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification
    const socket = useTls ? tls.connect({
      host,
      port,
      servername: sni && net.isIP(sni) !== 4 && net.isIP(sni) !== 6 ? sni : undefined,
      rejectUnauthorized: false,
      minVersion: 'TLSv1',
      ...(tlsOverrides || {}),
    }) : net.connect({ host, port })
    const finish = (value) => {
      if (settled) return
      settled = true
      socket.destroy()
      resolvePromise(value)
    }
    const buildResult = () => {
      const buffer = Buffer.concat(chunks)
      const http = parseHttpHead(buffer)
      return { tls: tlsInfo, http, banner: http ? '' : cleanBanner(buffer.toString('utf8')) }
    }
    socket.setTimeout(ASSET_HTTP_TIMEOUT_MS)
    socket.once(useTls ? 'secureConnect' : 'connect', () => {
      connected = true
      if (useTls) {
        let tlsProtocol = ''
        let tlsCipher = ''
        try {
          tlsProtocol = socket.getProtocol?.() || ''
          const cipher = socket.getCipher?.()
          tlsCipher = cipher?.standardName || cipher?.name || ''
        } catch {
          // 取不到协商参数时留空
        }
        const cert = socket.getPeerCertificate?.()
        if (cert && typeof cert === 'object' && cert.valid_to) {
          const validToMs = Date.parse(cert.valid_to)
          if (Number.isFinite(validToMs)) {
            tlsInfo = {
              subject: String(cert.subject?.CN || cert.subject?.O || ''),
              issuer: String(cert.issuer?.CN || cert.issuer?.O || ''),
              validTo: new Date(validToMs).toISOString().slice(0, 10),
              daysLeft: Math.floor((validToMs - Date.now()) / 86400000),
              protocol: tlsProtocol,
              cipher: tlsCipher,
            }
          }
        }
        if (!tlsInfo) {
          tlsInfo = { subject: '', issuer: '', validTo: '', daysLeft: 0, protocol: tlsProtocol, cipher: tlsCipher }
        }
      }
      const hostName = sni || host
      const hostHeader = net.isIP(hostName) === 6 ? `[${hostName}]` : hostName
      const portPart = port === 80 || port === 443 ? '' : `:${port}`
      socket.write(
        `HEAD / HTTP/1.1\r\nHost: ${hostHeader}${portPart}\r\nUser-Agent: dsh-vuln-hunter-asset-inventory/0.7\r\nAccept: */*\r\nConnection: close\r\n\r\n`,
      )
    })
    socket.on('data', (chunk) => {
      chunks.push(chunk)
      if (Buffer.concat(chunks).length >= 4096) finish(buildResult())
    })
    socket.once('timeout', () => finish(connected ? buildResult() : null))
    socket.once('error', () => finish(connected ? buildResult() : null))
    socket.once('close', () => {
      if (connected) finish(buildResult())
    })
  })
}

/** 把 TLS 版本探测的原始错误归类为三态 + not-probeable（用于把“客户端未提供协议”与“服务器明确拒绝”区分开）。 */
export function classifyTlsProbeError(error) {
  const code = String(error?.code ?? '')
  const message = String(error?.message ?? error ?? '')
  if (code === 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION' || /alert protocol version/i.test(message)) return 'refused'
  if (code === 'ERR_SSL_NO_PROTOCOLS_AVAILABLE' || /no protocols available/i.test(message)) return 'not-probeable'
  if (code === 'ERR_TLS_INVALID_PROTOCOL_VERSION' || /invalid protocol version/i.test(message)) return 'not-probeable'
  return 'indeterminate'
}

function probeSingleTlsVersion(host, port, sni, version) {
  return new Promise((resolvePromise) => {
    let settled = false
    let socket = null
    const finish = (state, reason = '') => {
      if (settled) return
      settled = true
      try {
        socket?.destroy()
      } catch {
        // ignore
      }
      resolvePromise({ state, reason })
    }
    try {
      socket = tls.connect({
        host,
        port,
        servername: sni && net.isIP(sni) !== 4 && net.isIP(sni) !== 6 ? sni : undefined,
        rejectUnauthorized: false,
        minVersion: version,
        maxVersion: version,
        ciphers: TLS_LEGACY_CIPHERS,
      })
    } catch (error) {
      finish(classifyTlsProbeError(error), String(error?.code || error?.message || error))
      return
    }
    socket.setTimeout(ASSET_HTTP_TIMEOUT_MS)
    socket.once('secureConnect', () => finish('enabled', ''))
    socket.once('timeout', () => finish('indeterminate', '连接超时'))
    socket.once('close', () => finish('indeterminate', '连接在握手完成前被关闭'))
    socket.once('error', (error) => {
      finish(classifyTlsProbeError(error), String(error?.code || error?.message || error))
    })
  })
}

/**
 * 对已确认支持 TLS 的端口做逐版本三态探测（TLS 1.0 / 1.1 各一次锁定版本的只读握手）。
 * - enabled：服务器接受该版本握手
 * - refused：服务器明确回 protocol_version 告警（正面证据）
 * - not-probeable：客户端未提供该协议（ERR_SSL_NO_PROTOCOLS_AVAILABLE / 版本字符串无效 / 预算不足 / 被开关关闭）
 * - indeterminate：超时、连接重置或其他无法判定的错误
 * SSLv2 / SSLv3 Node 与 OpenSSL 3.x 无法发起握手，固定如实标注 not-probeable（不代表安全）。
 */
export async function probeTlsVersions(host, port, sni = '', options = {}) {
  const negotiated = String(options.negotiated || '')
  const result = {
    negotiated,
    tls13: negotiated === 'TLSv1.3' ? 'enabled' : 'unknown',
    tls12: negotiated === 'TLSv1.2' ? 'enabled' : 'unknown',
    tls11: 'not-probeable',
    tls10: 'not-probeable',
    ssl3: 'not-probeable',
    ssl2: 'not-probeable',
    reason: '',
  }
  if (options.enabled === false) {
    result.reason = '未启用旧协议探测（legacyTlsProbe=false）'
    return result
  }
  const reasons = []
  for (const [field, version, label] of [
    ['tls11', 'TLSv1.1', 'TLS 1.1'],
    ['tls10', 'TLSv1', 'TLS 1.0'],
  ]) {
    if (options.takeProbe && !options.takeProbe()) {
      result[field] = 'not-probeable'
      reasons.push(`${label}: 连接预算不足，未探测`)
      continue
    }
    options.onExtraCheck?.()
    const probe = await probeSingleTlsVersion(host, port, sni, version)
    result[field] = probe.state
    if ((probe.state === 'indeterminate' || probe.state === 'not-probeable') && probe.reason) {
      reasons.push(`${label}: ${probe.reason}`)
    }
  }
  result.reason = reasons.join('；')
  return result
}

/** 尝试用锁定的旧协议（TLS 1.1 / TLS 1.0）+ SECLEVEL=0 握手，识别只肯说旧 TLS 的服务。 */
async function legacyTlsFingerprint(host, port, sni, options = {}) {
  for (const version of ['TLSv1.1', 'TLSv1']) {
    if (options.takeProbe && !options.takeProbe()) return null
    options.onExtraCheck?.()
    const finger = await httpFingerprint(host, port, true, sni, {
      minVersion: version,
      maxVersion: version,
      ciphers: TLS_LEGACY_CIPHERS,
    })
    if (finger && finger.tls) return { finger, version }
  }
  return null
}

/** 底层只读收发：建立一次连接、发送一个标准请求并读取有限响应（有上限、有超时）。 */
function probeExchange(host, port, useTls, sni, payload, timeoutMs = ASSET_HTTP_TIMEOUT_MS) {
  return new Promise((resolvePromise) => {
    let settled = false
    const chunks = []
    let socket
    try {
      // 只做只读版本查询，不校验证书链
      // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification
      socket = useTls
        ? tls.connect({
            host,
            port,
            servername: sni && net.isIP(sni) !== 4 && net.isIP(sni) !== 6 ? sni : undefined,
            rejectUnauthorized: false,
            minVersion: 'TLSv1.2',
          })
        : net.connect({ host, port })
    } catch {
      resolvePromise('')
      return
    }
    const finish = () => {
      if (settled) return
      settled = true
      try {
        socket.destroy()
      } catch {
        // ignore
      }
      resolvePromise(Buffer.concat(chunks).toString('utf8'))
    }
    socket.setTimeout(timeoutMs)
    socket.once(useTls ? 'secureConnect' : 'connect', () => {
      try {
        socket.write(payload)
      } catch {
        finish()
      }
    })
    socket.on('data', (chunk) => {
      chunks.push(chunk)
      if (Buffer.concat(chunks).length >= 8192) finish()
    })
    socket.once('timeout', finish)
    socket.once('error', finish)
    socket.once('close', finish)
  })
}

async function httpExchangeBody(host, port, useTls, sni, path) {
  const hostName = sni || host
  const hostHeader = net.isIP(hostName) === 6 ? `[${hostName}]` : hostName
  const portPart = port === 80 || port === 443 ? '' : `:${port}`
  const raw = await probeExchange(
    host,
    port,
    useTls,
    sni,
    `GET ${path} HTTP/1.1\r\nHost: ${hostHeader}${portPart}\r\nAccept: application/json\r\nUser-Agent: dsh-vuln-hunter-asset-inventory/0.7\r\nConnection: close\r\n\r\n`,
    ASSET_HTTP_TIMEOUT_MS,
  )
  const idx = raw.indexOf('\r\n\r\n')
  return idx >= 0 ? raw.slice(idx + 4) : raw
}

/**
 * 通道 2：协议级只读版本查询（默认关闭，需 deepProbe=true）。
 * 复用 detectExposedService 的服务识别结论，只发各协议的标准版本查询请求，不做认证、不发送攻击载荷。
 */
async function runDeepProbe(entry, host, port, sni, options) {
  const exposed = detectExposedService(entry)
  const serviceName = exposed?.service || ''
  let probe = null
  if (/Elasticsearch/i.test(serviceName) || /X-Elastic-Product:\s*Elasticsearch/i.test(entry.httpServer || '')) {
    probe = {
      kind: 'Elasticsearch GET /',
      run: async () => {
        const body = await httpExchangeBody(host, port, entry.protocol === 'https', sni, '/')
        try {
          const data = JSON.parse(body)
          const version = String(data?.version?.number ?? '').trim()
          if (/^\d+\.\d+/.test(version)) return { version, text: `Elasticsearch ${version}` }
        } catch {
          // 非 JSON 响应视为未取得版本
        }
        return null
      },
    }
  } else if (/Docker/i.test(serviceName)) {
    probe = {
      kind: 'Docker API GET /version',
      run: async () => {
        const body = await httpExchangeBody(host, port, entry.protocol === 'https', sni, '/version')
        try {
          const data = JSON.parse(body)
          const version = String(data?.ServerVersion ?? '').trim()
          if (/^\d+\.\d+/.test(version)) return { version, text: `Docker Engine ${version}` }
        } catch {
          // 非 JSON 响应视为未取得版本
        }
        return null
      },
    }
  } else if (/Redis/i.test(serviceName)) {
    probe = {
      kind: 'Redis INFO server',
      run: async () => {
        const body = await probeExchange(host, port, entry.protocol === 'https', sni, 'INFO server\r\n')
        const match = /redis_version:([0-9][0-9A-Za-z.-]*)/.exec(body)
        if (match) return { version: match[1], text: `Redis ${match[1]}` }
        return null
      },
    }
  } else if (/Memcached/i.test(serviceName)) {
    probe = {
      kind: 'Memcached version',
      run: async () => {
        const body = await probeExchange(host, port, entry.protocol === 'https', sni, 'version\r\n')
        const match = /VERSION\s+([0-9][0-9A-Za-z.-]*)/.exec(body)
        if (match) return { version: match[1], text: `Memcached ${match[1]}` }
        return null
      },
    }
  } else if (/MongoDB/i.test(serviceName)) {
    return { note: 'MongoDB 版本查询需要二进制 wire protocol（buildInfo），本工具不做协议级探测，保持未探测' }
  }
  if (!probe) return null
  if (options.takeProbe && !options.takeProbe()) {
    return { note: `${probe.kind}：连接预算不足，未探测` }
  }
  options.onExtraCheck?.()
  let result = null
  try {
    result = await probe.run()
  } catch {
    result = null
  }
  return { probe, result, usage: `${host}:${port} ${probe.kind}` }
}

async function probePort(host, port, sni = '', options = {}) {
  const tcp = await tcpConnect(host, port, ASSET_TIMEOUT_MS)
  if (!tcp.ok) return { open: false }
  const preferTls = TLS_PORTS.has(port)
  let finger = null
  let tlsOnly = ''
  if (preferTls) finger = await httpFingerprint(host, port, true, sni)
  if (!finger) finger = await httpFingerprint(host, port, false, sni)
  if (!preferTls && finger && !finger.http && !finger.banner) {
    const tlsTry = await httpFingerprint(host, port, true, sni)
    if (tlsTry && tlsTry.tls) finger = tlsTry
  }
  // 只支持 TLS 1.0/1.1 的服务：OpenSSL 3 的默认握手不会提供旧协议，需单独锁版本探测，避免被误判成 tcp/横幅
  const noTlsSignal = !finger?.tls && !finger?.http && (!finger?.banner || String(finger.banner).length < 4)
  if (noTlsSignal) {
    const legacy = await legacyTlsFingerprint(host, port, sni, options)
    if (legacy) {
      finger = legacy.finger
      tlsOnly = 'legacy'
    }
  }
  const tlsInfo = finger?.tls ?? null
  const http = finger?.http ?? null
  const banner = finger?.banner ?? ''
  const serverText = http
    ? [
        http.server,
        http.poweredBy ? `X-Powered-By: ${http.poweredBy}` : '',
        http.headers?.apiVersion ? `Api-Version: ${http.headers.apiVersion}` : '',
        http.headers?.elasticProduct ? `X-Elastic-Product: ${http.headers.elasticProduct}` : '',
      ]
        .filter(Boolean)
        .join(' / ')
    : ''
  const entry = {
    port,
    protocol: tlsInfo ? 'https' : http ? 'http' : banner ? 'banner' : 'tcp',
    httpStatus: http ? http.status : 0,
    httpServer: serverText,
    tlsSubject: tlsInfo ? tlsInfo.subject : '',
    tlsIssuer: tlsInfo ? tlsInfo.issuer : '',
    tlsValidTo: tlsInfo ? tlsInfo.validTo : '',
    tlsDaysLeft: tlsInfo ? tlsInfo.daysLeft : 0,
    tlsProtocol: tlsInfo ? tlsInfo.protocol || '' : '',
    tlsCipher: tlsInfo ? tlsInfo.cipher || '' : '',
    missingSecurityHeaders: computeMissingSecurityHeaders(http, Boolean(tlsInfo)),
    banner: banner.slice(0, 120),
  }
  if (tlsInfo) {
    entry.tlsProbe = await probeTlsVersions(host, port, sni, {
      negotiated: tlsInfo.protocol || '',
      enabled: options.legacyTlsProbe !== false,
      takeProbe: options.takeProbe,
      onExtraCheck: options.onExtraCheck,
    })
    if (tlsOnly) entry.tlsOnly = 'legacy'
  }
  if (http) {
    if (http.runtime) entry.httpRuntime = String(http.runtime).slice(0, 160)
    if (http.generator) entry.httpGenerator = String(http.generator).slice(0, 160)
    if (http.aspNet) entry.httpAspNet = String(http.aspNet).slice(0, 160)
    if (http.jenkins) entry.httpJenkins = String(http.jenkins).slice(0, 160)
  }
  if (options.deepProbe === true) {
    const deep = await runDeepProbe(entry, host, port, sni, options)
    if (deep?.usage) {
      if (deep.result?.text) entry.probeVersion = deep.result.text
      options.onDeepProbe?.(deep.usage + (deep.result?.text ? ` → ${deep.result.text}` : ' → 未取得版本'))
    }
    if (deep?.note) options.onDeepProbeNote?.(deep.note)
  }
  return { open: true, entry }
}

// ---------- 本机监听面归属（端口 → 进程）与操作系统识别 ----------

const LOCAL_BIND_RANK = { all: 3, specific: 2, loopback: 1, unknown: 0 }

/** Windows FileVersion 可能是 `2017,09,25,3` 或带 `(WinBuild…)` 后缀，统一归一为点分数字串。 */
export function normalizeFileVersion(raw) {
  let text = String(raw ?? '').trim()
  if (!text) return ''
  text = text.replace(/\([^)]*\)/g, ' ').trim()
  text = text.replace(/,/g, '.').replace(/\s+/g, '.')
  text = text.replace(/\.{2,}/g, '.').replace(/^\.+|\.+$/g, '')
  return text
}

/**
 * 归一化监听端口列表：同一端口只保留绑定最宽的一条（0.0.0.0 / :: > 具体地址 > 127.* / ::1）。
 * 返回 { totals, byPort: Map<port, listener> }；totals.listeners 为去重后的端口数。
 */
export function summarizeLocalListeners(listeners) {
  const byPort = new Map()
  for (const raw of Array.isArray(listeners) ? listeners : []) {
    if (!raw || typeof raw !== 'object') continue
    const port = Number(raw.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue
    const address = String(raw.address ?? '').trim()
    let bind = ['all', 'specific', 'loopback'].includes(raw.bind) ? raw.bind : ''
    if (!bind) {
      if (address === '0.0.0.0' || address === '::' || address === '[::]' || address === '*') bind = 'all'
      else if (address.startsWith('127.') || address === '::1' || address === '[::1]') bind = 'loopback'
      else bind = address ? 'specific' : 'unknown'
    }
    const entry = {
      port,
      address,
      bind,
      pid: Number(raw.pid) || 0,
      processName: String(raw.processName ?? '').trim(),
      service: String(raw.service ?? '').trim(),
      exePath: String(raw.exePath ?? '').trim(),
      fileVersion: String(raw.fileVersion ?? '').trim(),
      product: String(raw.product ?? '').trim(),
      company: String(raw.company ?? '').trim(),
    }
    const existing = byPort.get(port)
    if (!existing || (LOCAL_BIND_RANK[bind] ?? 0) > (LOCAL_BIND_RANK[existing.bind] ?? 0)) byPort.set(port, entry)
  }
  const totals = { listeners: byPort.size, all: 0, loopback: 0, specific: 0 }
  for (const item of byPort.values()) {
    if (item.bind === 'all') totals.all += 1
    else if (item.bind === 'loopback') totals.loopback += 1
    else if (item.bind === 'specific') totals.specific += 1
  }
  return { totals, byPort }
}

export function normalizeOsInfo(raw) {
  if (!raw || typeof raw !== 'object') return null
  const version = String(raw.version ?? '').trim()
  const build = String(raw.build ?? '').trim() || version.split('.')[2] || ''
  const displayVersion = String(raw.displayVersion ?? '').trim()
  const caption = String(raw.caption ?? '').trim()
  const name = String(raw.name ?? '').trim() || caption
  let family = String(raw.family ?? '').trim().toLowerCase()
  const id = String(raw.id ?? '').trim().toLowerCase()
  if (!family) {
    if (/windows/i.test(name) || /^\d+\.\d+\.\d+/.test(version)) family = 'windows'
    else if (id) family = 'linux'
    else if (/darwin|mac/i.test(name)) family = 'darwin'
  }
  const parts = [name || family, displayVersion, version ? `（${version}）` : ''].filter(Boolean)
  return { family, id, name, version, build, displayVersion, label: parts.join(' ').replace(/\s+（/, '（') || '未知操作系统' }
}

/** Windows 按 build 在 latest 中反查周期（10.0.19045 → 10-22h2），再退 DisplayVersion；Linux 按版本号归一匹配。 */
export function matchOsEolCycle(slug, cycles, osInfo) {
  const os = normalizeOsInfo(osInfo)
  if (!os || !Array.isArray(cycles)) return null
  if (slug === 'windows') {
    const build = os.build || os.version.split('.')[2] || ''
    let hit = null
    if (build) {
      hit =
        cycles.find(
          (cycle) =>
            String(cycle.latest ?? '') === `10.0.${build}` || String(cycle.latest ?? '').startsWith(`10.0.${build}.`),
        ) ?? null
    }
    if (!hit && os.displayVersion) {
      const wanted = `10-${os.displayVersion.toLowerCase()}`
      hit = cycles.find((cycle) => String(cycle.cycle).toLowerCase() === wanted) ?? null
    }
    if (!hit && os.version) hit = cycles.find((cycle) => String(cycle.latest ?? '') === os.version) ?? null
    return hit
  }
  const norm = (value) =>
    String(value ?? '')
      .trim()
      .replace(/^v/i, '')
      .split('.')
      .map((part) => String(Number(part)))
      .join('.')
  const target = norm(os.version)
  if (!target) return null
  return (
    cycles.find((cycle) => norm(cycle.cycle) === target) ??
    cycles.find((cycle) => target.startsWith(`${norm(cycle.cycle)}.`)) ??
    null
  )
}

function runSpawnIgnored(cmd, args, timeoutMs) {
  return new Promise((resolvePromise) => {
    let settled = false
    let child = null
    try {
      child = spawn(cmd, args, { stdio: 'ignore', windowsHide: true })
    } catch (error) {
      resolvePromise({ ok: false, error: error?.code || error?.message || String(error) })
      return
    }
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try {
        child.kill()
      } catch {
        // ignore
      }
      resolvePromise({ ok: false, error: '采集超时' })
    }, timeoutMs)
    child.once('error', (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({ ok: false, error: error?.code || error?.message || String(error) })
    })
    child.once('exit', (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({ ok: code === 0, error: code === 0 ? '' : `退出码 ${code}` })
    })
  })
}

async function readJsonFileLenient(file) {
  const raw = await readFile(file, 'utf8')
  return JSON.parse(raw.replace(/^\uFEFF/, ''))
}

function localTempFile() {
  return join(tmpdir(), `vuln-hunter-listeners-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.json`)
}

/**
 * Windows：调用 PowerShell 采集监听面。受沙箱限制时子进程管道 stdout 可能 EPERM，
 * 因此让 PowerShell 把 JSON 写到临时文件（stdio 忽略），Node 只等退出码后读文件。
 */
async function collectWindowsLocalSurface() {
  if (!existsSync(LOCAL_LISTENERS_PS1)) return { ok: false, error: `缺少本机监听面采集脚本：${LOCAL_LISTENERS_PS1}` }
  const outFile = localTempFile()
  try {
    const run = await runSpawnIgnored(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', LOCAL_LISTENERS_PS1, '-OutFile', outFile],
      15000,
    )
    if (!run.ok) return { ok: false, error: `PowerShell 采集失败：${run.error || '未知错误'}` }
    let data
    try {
      data = await readJsonFileLenient(outFile)
    } catch (error) {
      return { ok: false, error: `读取 PowerShell 输出失败：${error?.code || error?.message || error}` }
    }
    if (Array.isArray(data)) return { ok: true, os: null, listeners: data }
    if (data && typeof data === 'object' && Array.isArray(data.listeners)) {
      return { ok: true, os: data.os ?? null, listeners: data.listeners }
    }
    return { ok: false, error: 'PowerShell 输出格式无法识别' }
  } finally {
    unlink(outFile).catch(() => {})
  }
}

/** Linux：优先 `ss -H -ltnp`；没有 ss 或失败时用 /proc/net/tcp* + /proc/<pid>/fd 纯 Node 反查。 */
async function collectProcNetListeners() {
  const inodeToEntries = new Map()
  for (const file of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let text = ''
    try {
      text = await readFile(file, 'utf8')
    } catch {
      continue
    }
    for (const line of text.split(/\r?\n/).slice(1)) {
      const parts = line.trim().split(/\s+/)
      if (parts.length < 10 || parts[3] !== '0A') continue
      const [addrHex, portHex] = String(parts[1]).split(':')
      const port = parseInt(portHex, 16)
      if (!port) continue
      const address = file.endsWith('tcp6')
        ? addrHex === '0'.repeat(32)
          ? '::'
          : /^0{24}01000000$/i.test(addrHex)
            ? '::1'
            : 'ipv6-specific'
        : [6, 4, 2, 0].map((shift) => parseInt(addrHex.slice(shift, shift + 2), 16)).join('.')
      const list = inodeToEntries.get(parts[9]) ?? []
      list.push({ port, address })
      inodeToEntries.set(parts[9], list)
    }
  }
  if (inodeToEntries.size === 0) return []
  let pids = []
  try {
    pids = (await readdir('/proc')).filter((name) => /^\d+$/.test(name))
  } catch {
    return []
  }
  const owners = new Map()
  for (const pid of pids) {
    let fds = []
    try {
      fds = await readdir(`/proc/${pid}/fd`)
    } catch {
      continue
    }
    for (const fd of fds) {
      let link = ''
      try {
        link = await readlink(`/proc/${pid}/fd/${fd}`)
      } catch {
        continue
      }
      const match = /^socket:\[(\d+)\]$/.exec(link)
      if (match && inodeToEntries.has(match[1]) && !owners.has(match[1])) {
        let comm = ''
        try {
          comm = (await readFile(`/proc/${pid}/comm`, 'utf8')).trim()
        } catch {
          // 读不到进程名时记为 unknown
        }
        owners.set(match[1], { pid: Number(pid), processName: comm || 'unknown' })
      }
    }
  }
  const listeners = []
  for (const [inode, entries] of inodeToEntries) {
    const owner = owners.get(inode) ?? { pid: 0, processName: 'unknown' }
    for (const entry of entries) listeners.push({ ...entry, ...owner })
  }
  return listeners
}

async function collectLinuxLocalSurface() {
  let os = null
  try {
    const text = await readFile('/etc/os-release', 'utf8')
    const get = (key) => {
      const match = new RegExp(`^${key}=(.*)$`, 'm').exec(text)
      return match ? match[1].trim().replace(/^["']|["']$/g, '') : ''
    }
    os = { family: 'linux', id: get('ID'), name: get('NAME') || get('PRETTY_NAME'), version: get('VERSION_ID') }
  } catch {
    os = null
  }
  try {
    const { stdout } = await execFileAsync('ss', ['-H', '-ltnp'], { timeout: 8000, maxBuffer: 1024 * 1024 })
    const listeners = []
    for (const line of String(stdout).split(/\r?\n/)) {
      const trimmed = line.trim()
      if (!trimmed) continue
      const tokens = trimmed.split(/\s+/)
      const local = tokens[3] || ''
      const idx = local.lastIndexOf(':')
      if (idx <= 0) continue
      const port = Number(local.slice(idx + 1))
      if (!port) continue
      const hostPart = local.slice(0, idx).replace(/^\[|\]$/g, '').replace(/%\S+$/, '')
      const rest = tokens.slice(5).join(' ')
      const pm = /users:\(\("([^"]+)",pid=(\d+)/.exec(rest)
      listeners.push({
        port,
        address: hostPart === '*' ? '0.0.0.0' : hostPart,
        pid: pm ? Number(pm[2]) : 0,
        processName: pm ? pm[1] : 'unknown',
      })
    }
    if (listeners.length > 0) return { ok: true, os, listeners }
  } catch {
    // ss 不可用或失败，继续尝试 /proc 反查
  }
  try {
    const listeners = await collectProcNetListeners()
    if (listeners.length > 0) return { ok: true, os, listeners }
  } catch {
    // ignore
  }
  return { ok: false, error: '未采集到监听端口：ss 与 /proc 反查均不可用或没有权限' }
}

async function collectDarwinLocalSurface() {
  try {
    const { stdout } = await execFileAsync('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN'], {
      timeout: 8000,
      maxBuffer: 1024 * 1024,
    })
    const listeners = []
    for (const line of String(stdout).split(/\r?\n/).slice(1)) {
      const tokens = line.trim().split(/\s+/)
      if (tokens.length < 9) continue
      const name = tokens[tokens.length - 1]
      const idx = name.lastIndexOf(':')
      if (idx <= 0) continue
      const port = Number(name.slice(idx + 1))
      if (!port) continue
      const hostPart = name.slice(0, idx)
      listeners.push({
        port,
        address: hostPart === '*' ? '0.0.0.0' : hostPart,
        pid: Number(tokens[1]) || 0,
        processName: tokens[0] || 'unknown',
      })
    }
    return { ok: true, os: null, listeners }
  } catch (error) {
    return { ok: false, error: `lsof 采集失败：${error?.code || error?.message || error}` }
  }
}

/** 采集本机监听面：显式文件优先，否则按平台采集；任何失败都降级为 unavailable，不抛错。 */
async function collectLocalSurface(options = {}) {
  const requested = options.requested === true
  const zeroTotals = () => ({ listeners: 0, all: 0, loopback: 0, specific: 0 })
  if (!requested) {
    return {
      output: {
        requested: false,
        available: false,
        source: 'none',
        reason: '未启用本机监听面归属（清单需设置 allowLocalSurface 或资产设置 localSurface）',
        totals: zeroTotals(),
        gaps: [],
      },
      byPort: null,
      os: null,
    }
  }
  const explicitPath = String(options.localListenersPath ?? '').trim()
  let data = null
  let source = ''
  let reason = ''
  if (explicitPath) {
    const file = resolve(explicitPath)
    try {
      const parsed = await readJsonFileLenient(file)
      if (Array.isArray(parsed)) data = { listeners: parsed, os: null }
      else if (parsed && typeof parsed === 'object' && Array.isArray(parsed.listeners)) {
        data = { listeners: parsed.listeners, os: parsed.os ?? null }
      } else reason = `监听面文件格式无法识别（需要数组或 {os, listeners}）：${file}`
      source = 'file'
    } catch (error) {
      reason = `读取本机监听面文件失败：${file}（${error?.code || error?.message || error}）`
    }
  } else if (process.platform === 'win32') {
    const result = await collectWindowsLocalSurface()
    if (result.ok) {
      data = { listeners: result.listeners, os: result.os }
      source = 'plugin'
    } else reason = result.error
  } else if (process.platform === 'linux') {
    const result = await collectLinuxLocalSurface()
    if (result.ok) {
      data = { listeners: result.listeners, os: result.os }
      source = 'plugin'
    } else reason = result.error
  } else if (process.platform === 'darwin') {
    const result = await collectDarwinLocalSurface()
    if (result.ok) {
      data = { listeners: result.listeners, os: result.os }
      source = 'plugin'
    } else reason = result.error
  } else {
    reason = `当前平台（${process.platform}）不支持本机监听面采集，请使用 localListenersPath 提供导出的 JSON`
  }
  if (!data) {
    return {
      output: {
        requested: true,
        available: false,
        source: 'unavailable',
        reason: reason || '本机监听面采集失败',
        totals: zeroTotals(),
        gaps: [],
      },
      byPort: null,
      os: null,
    }
  }
  const { totals, byPort } = summarizeLocalListeners(data.listeners)
  return {
    output: { requested: true, available: true, source, reason: '', totals, gaps: [] },
    byPort,
    os: data.os ? normalizeOsInfo(data.os) : null,
  }
}

/** 为某个被扫描的开放端口匹配本机监听记录（同端口 + 绑定范围匹配目标地址）。 */
function pickLocalListener(byPort, port, targetAddress) {
  if (!byPort) return null
  const listener = byPort.get(Number(port))
  if (!listener) return null
  const address = String(targetAddress || '')
  const isLoopbackTarget = address.startsWith('127.') || address === '::1'
  if (listener.bind === 'loopback' && !isLoopbackTarget) return null
  if (listener.bind === 'specific' && listener.address && listener.address !== address) return null
  return listener
}

function applyLocalListenerToPort(port, listener, includePaths) {
  port.bind = listener.bind
  if (listener.processName) port.processName = listener.processName
  if (listener.service) port.service = listener.service
  if (includePaths && listener.exePath) port.exePath = listener.exePath
  if (listener.fileVersion) port.fileVersion = listener.fileVersion
  if (listener.product) port.product = listener.product
  if (listener.company) port.company = listener.company
}

/** 对比“授权清单覆盖的端口”与“实际监听端口”，找出未纳入清单的非回环监听（只提示，不自动扫描）。 */
function computeLocalSurfaceGaps(localByPort, plan) {
  const scopePorts = new Set()
  // 只把开启 localSurface 的目标端口视为“本机已授权端口”，避免远程资产的端口误算成覆盖
  for (const asset of plan.assets) {
    if (asset.localSurface !== true) continue
    for (const port of asset.ports) scopePorts.add(Number(port))
  }
  const gaps = []
  let covered = 0
  let reachable = 0
  for (const listener of localByPort.values()) {
    if (listener.bind === 'all' || listener.bind === 'specific') {
      reachable += 1
      if (scopePorts.has(listener.port)) covered += 1
      else {
        gaps.push({
          port: listener.port,
          bind: listener.bind,
          processName: listener.processName || '',
          service: listener.service || '',
        })
      }
    }
  }
  gaps.sort((a, b) => a.port - b.port)
  return { gaps, reachable, covered }
}

function coverageRisk(localSurface, coverage) {
  if (!localSurface?.available || !coverage || !Array.isArray(coverage.gaps) || coverage.gaps.length === 0) return []
  const gaps = coverage.gaps
  const preview = gaps
    .slice(0, 10)
    .map((gap) => `${gap.port}（${gap.processName || '未知进程'}${gap.service ? ` / 服务 ${gap.service}` : ''}，${gap.bind}）`)
    .join('、')
  return [
    {
      name: '本机监听面',
      address: 'local',
      port: 0,
      category: 'coverage',
      level: 'medium',
      title: `监听面大于授权清单（实际 ${coverage.reachable} 个 / 清单覆盖 ${coverage.covered} 个）`,
      detail:
        `本机实际有 ${coverage.reachable} 个非回环监听端口，其中 ${coverage.covered} 个在授权清单内；以下 ${gaps.length} 个未纳入清单：${preview}${gaps.length > 10 ? ` 等 ${gaps.length} 个` : ''}。` +
        `这属于漏扫提示：本工具不会自动扫描清单外的端口；如确属应纳管资产，请将其补充到授权清单后单独授权扫描。`,
    },
  ]
}

function summarizeLocalSurface(localSurface) {
  if (!localSurface?.requested) return ''
  if (!localSurface.available) return `未采集本机监听面：${localSurface.reason || '采集失败'}。`
  const totals = localSurface.totals || {}
  const head = `本机监听面归属（来源 ${localSurface.source === 'file' ? '本地导出文件' : '本机实时采集'}）：共 ${totals.listeners ?? 0} 个监听端口（全网卡 ${totals.all ?? 0} / 指定地址 ${totals.specific ?? 0} / 回环 ${totals.loopback ?? 0}）。`
  const gaps = Array.isArray(localSurface.gaps) ? localSurface.gaps : []
  if (gaps.length === 0) return `${head}非回环监听端口均已包含在授权清单内。`
  const preview = gaps
    .slice(0, 8)
    .map((gap) => `${gap.port}（${gap.processName || '未知进程'}${gap.service ? `/${gap.service}` : ''}，${gap.bind}）`)
    .join('、')
  return `${head}监听面大于授权清单：${gaps.length} 个非回环端口未纳入清单（${preview}${gaps.length > 8 ? ' 等' : ''}），已作为覆盖风险提示，不会自动扫描。`
}

// 本机可执行文件 → 生命周期产品（只收录 endoflife.date 真有周期数据的开源组件）
const LOCAL_COMPONENT_RULES = [
  { re: /^nginx(\.exe)?$/i, product: 'nginx', slug: 'nginx' },
  { re: /^(httpd|apache2)(\.exe)?$/i, product: 'Apache HTTP Server', slug: 'apache-http-server' },
  { re: /^mysqld(\.exe)?$/i, product: 'MySQL', slug: 'mysql' },
  { re: /^postgres(ql)?(\.exe)?$/i, product: 'PostgreSQL', slug: 'postgresql' },
  { re: /^redis[-_]?server(\.exe)?$/i, product: 'Redis', slug: 'redis' },
  { re: /^dockerd(\.exe)?$/i, product: 'Docker Engine', slug: 'docker-engine' },
  { re: /^node(\.exe)?$/i, product: 'Node.js', slug: 'nodejs' },
  { re: /^python[0-9.]*(\.exe)?$/i, product: 'Python', slug: 'python' },
  { re: /^java(w)?(\.exe)?$/i, product: 'Java', slug: '' },
  { re: /^sshd?(\.exe)?$/i, product: 'OpenSSH', slug: '' },
]

// Windows 系统进程/组件：由本机操作系统 EOL 统一覆盖，不逐个塞进“无公开情报源”清单
const OS_COMPONENT_RE = /^(svchost|services|lsass|wininit|system|csrss|smss|winlogon|spoolsv|lsm|winlogon)(\.exe)?$/i

/**
 * 通道 3：本机二进制归属（最高优先级信源，由 localSurface 提供 processName / product / fileVersion）。
 * 返回 { kind, product, processName, service, version, rawVersion, slug, label }：
 * - oss-eol：命中开源组件表，交给 EOL 通道（版本缺失时进 eolUnknown）
 * - no-intel-source：专有商业软件或未收录组件（有版本号），明确列入“无公开情报源”
 * - local-binary：本机二进制没有可识别版本信息
 */
export function parseLocalFingerprint(entry) {
  const processName = String(entry?.processName ?? '').trim()
  const product = String(entry?.product ?? '').trim()
  const rawVersion = String(entry?.fileVersion ?? '').trim()
  const service = String(entry?.service ?? '').trim()
  if (!processName && !product && !rawVersion) return null
  const version = normalizeFileVersion(rawVersion)
  const exeBase = entry?.exePath ? basename(String(entry.exePath)) : ''
  const probeNames = [exeBase, processName, product].filter(Boolean)
  if (OS_COMPONENT_RE.test(processName) || OS_COMPONENT_RE.test(exeBase) || /Microsoft.*Windows.*Operating System/i.test(product)) {
    return {
      kind: 'os-component',
      product: product || processName,
      slug: '',
      processName,
      service,
      version,
      rawVersion,
      label: `${product || processName}${version ? ` ${version}` : ''}（本机操作系统组件，由 OS 级 EOL 统一覆盖）`,
    }
  }
  for (const rule of LOCAL_COMPONENT_RULES) {
    if (rule.re.test(processName) || rule.re.test(exeBase) || (product && rule.re.test(product))) {
      return {
        kind: 'oss-eol',
        product: rule.product,
        slug: rule.slug,
        processName,
        service,
        version,
        rawVersion,
        label: `${rule.product}${version ? ` ${version}` : ''}（本机进程 ${processName || exeBase || product}）`,
      }
    }
  }
  const identity = product && product !== processName ? `${processName || product} / ${product}` : processName || product || exeBase || '未知进程'
  return {
    kind: version ? 'no-intel-source' : 'local-binary',
    product: product || processName || exeBase,
    slug: '',
    processName,
    service,
    version,
    rawVersion,
    label: `${identity}${version ? ` ${version}` : ''}`,
  }
}

function computeMissingSecurityHeaders(http, isHttps) {
  if (!http) return []
  const headers = http.headers || {}
  const missing = []
  const csp = String(headers.csp || '').trim()
  if (!csp) missing.push('Content-Security-Policy')
  if (isHttps && !String(headers.hsts || '').trim()) missing.push('Strict-Transport-Security')
  if (!String(headers.xFrameOptions || '').trim() && !/frame-ancestors/i.test(csp)) missing.push('X-Frame-Options')
  if (!String(headers.xContentTypeOptions || '').trim()) missing.push('X-Content-Type-Options')
  if (!String(headers.referrerPolicy || '').trim()) missing.push('Referrer-Policy')
  if (!String(headers.permissionsPolicy || '').trim()) missing.push('Permissions-Policy')
  return missing
}

// ---------- 资产巡检历史快照、对比与指纹核对 ----------

const ASSET_HISTORY_DIR = '.vuln-hunter-history'
const ASSET_HISTORY_LIMIT = 30
const ASSET_MAX_FINGERPRINT_CHECKS = 20

// 只映射能确定对应 OSV 生态包的服务指纹，宁缺毋滥；映射不到的产品明确列为“未纳入核对”
const FINGERPRINT_RULES = [
  { re: /Jetty\(([0-9][0-9A-Za-z._-]*)\)/i, product: 'Eclipse Jetty', ecosystem: 'Maven', package: 'org.eclipse.jetty:jetty-server' },
  { re: /gunicorn\/([0-9][0-9A-Za-z._-]*)/i, product: 'Gunicorn', ecosystem: 'PyPI', package: 'gunicorn' },
  { re: /Werkzeug\/([0-9][0-9A-Za-z._-]*)/i, product: 'Werkzeug', ecosystem: 'PyPI', package: 'werkzeug' },
  { re: /TwistedWeb\/([0-9][0-9A-Za-z._-]*)/i, product: 'Twisted Web', ecosystem: 'PyPI', package: 'Twisted' },
  { re: /CherryPy\/([0-9][0-9A-Za-z._-]*)/i, product: 'CherryPy', ecosystem: 'PyPI', package: 'CherryPy' },
  { re: /waitress\/([0-9][0-9A-Za-z._-]*)/i, product: 'Waitress', ecosystem: 'PyPI', package: 'waitress' },
  { re: /TornadoServer\/([0-9][0-9A-Za-z._-]*)/i, product: 'Tornado', ecosystem: 'PyPI', package: 'tornado' },
  { re: /\baiohttp\/([0-9][0-9A-Za-z._-]*)/i, product: 'aiohttp', ecosystem: 'PyPI', package: 'aiohttp' },
  { re: /\buvicorn\/([0-9][0-9A-Za-z._-]*)/i, product: 'Uvicorn', ecosystem: 'PyPI', package: 'uvicorn' },
  { re: /\bdaphne\/([0-9][0-9A-Za-z._-]*)/i, product: 'Daphne', ecosystem: 'PyPI', package: 'daphne' },
  { re: /\bmod_wsgi\/([0-9][0-9A-Za-z._-]*)/i, product: 'mod_wsgi', ecosystem: 'PyPI', package: 'mod_wsgi' },
  { re: /\bmeinheld\/([0-9][0-9A-Za-z._-]*)/i, product: 'Meinheld', ecosystem: 'PyPI', package: 'meinheld' },
  { re: /\bUndertow\/([0-9][0-9A-Za-z._-]*)/i, product: 'Undertow', ecosystem: 'Maven', package: 'io.undertow:undertow-core' },
  { re: /\bWEBrick\/([0-9][0-9A-Za-z._-]*)/i, product: 'WEBrick', ecosystem: 'RubyGems', package: 'webrick' },
  { re: /Passenger(?:\([^)]{0,8}\))?[\s/]*([0-9][0-9A-Za-z._-]*)/i, product: 'Phusion Passenger', ecosystem: 'RubyGems', package: 'passenger' },
  { re: /\bCowboy\/([0-9][0-9A-Za-z._-]*)/i, product: 'Cowboy', ecosystem: 'Hex', package: 'cowboy' },
  { re: /\bRails[\/\s:]+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, product: 'Ruby on Rails', ecosystem: 'RubyGems', package: 'railties' },
  { re: /\bExpress[\/\s:]+v?([0-9]+\.[0-9]+\.[0-9]+)/i, product: 'Express', ecosystem: 'npm', package: 'express' },
]

// 常见但 OSV 不覆盖（或响应头不带版本、无法核对）的产品：明确提示“未纳入核对”，并带原因分类
const FINGERPRINT_UNMAPPED_RULES = [
  { re: /nginx\/([0-9][0-9A-Za-z._-]*)/i, product: 'nginx', reason: 'no-osv-ecosystem' },
  { re: /openresty\/([0-9][0-9A-Za-z._-]*)/i, product: 'OpenResty', reason: 'no-osv-ecosystem' },
  { re: /Apache\/([0-9][0-9A-Za-z._-]*)/i, product: 'Apache HTTP Server', reason: 'no-osv-ecosystem' },
  { re: /Microsoft-IIS\/([0-9][0-9A-Za-z._-]*)/i, product: 'Microsoft IIS', reason: 'no-osv-ecosystem' },
  { re: /PHP\/([0-9][0-9A-Za-z._-]*)/i, product: 'PHP', reason: 'no-osv-ecosystem' },
  { re: /OpenSSH[_-]([0-9][0-9A-Za-z._-]*)/i, product: 'OpenSSH', reason: 'no-osv-ecosystem' },
  { re: /Apache-Coyote\b/i, product: 'Apache Tomcat (Apache-Coyote 为协议标识，响应头不含 Tomcat 版本)', reason: 'version-not-exposed' },
  { re: /\bKestrel\b/i, product: 'ASP.NET Core Kestrel（响应头不含版本）', reason: 'version-not-exposed' },
  { re: /X-Powered-By:\s*Express\b/i, product: 'Express（响应头不含版本）', reason: 'version-not-exposed' },
  { re: /\bCaddy\b/i, product: 'Caddy（响应头不含版本）', reason: 'version-not-exposed' },
  { re: /\bHypercorn\b/i, product: 'Hypercorn（响应头不含版本）', reason: 'version-not-exposed' },
  { re: /\buvicorn\b/i, product: 'Uvicorn（响应头不含版本）', reason: 'version-not-exposed' },
  { re: /\bpuma\b/i, product: 'Puma（响应头不含版本）', reason: 'version-not-exposed' },
  { re: /^(?:X-Generator:\s*)?WordPress[\/\s:]*v?([0-9][0-9A-Za-z._-]*)/i, product: 'WordPress', reason: 'no-osv-ecosystem' },
  { re: /^(?:X-Generator:\s*)?Drupal[\/\s:]*v?([0-9][0-9A-Za-z._-]*)/i, product: 'Drupal', reason: 'no-osv-ecosystem' },
  { re: /^(?:X-Generator:\s*)?Joomla!?[\/\s:]*(?:version\s*)?v?([0-9][0-9A-Za-z._-]*)/i, product: 'Joomla', reason: 'no-osv-ecosystem' },
]

const FINGERPRINT_UNMAPPED_REASON_TEXT = {
  'no-osv-ecosystem': 'OSV 无该产品上游生态（响应头给出的是上游版本，不能冒充发行版包版本）',
  'version-not-exposed': '响应头/横幅不含可解析的版本号',
  'no-intel-source': '无公开情报源（专有商业软件或未收录组件），建议查阅厂商安全公告',
  'budget-exceeded': '超出单次指纹核对上限',
  'local-binary': '本机二进制未提供可识别版本信息',
}

function formatUnmappedEntry(where, label, category) {
  const reason = FINGERPRINT_UNMAPPED_REASON_TEXT[category] || '未能核对'
  return `${where}${label}：${reason} [${category}]`
}

const PORT_DIFF_FIELDS = [
  ['protocol', '协议'],
  ['httpStatus', 'HTTP 状态'],
  ['httpServer', '服务指纹'],
  ['tlsSubject', '证书主题'],
  ['tlsIssuer', '证书签发者'],
  ['tlsValidTo', '证书到期'],
  ['banner', '服务横幅'],
]

/** 指纹文本源有序列表（命中源会回记到 attributionSource）。 */
function fingerprintSources(entry) {
  const sources = []
  const push = (source, text) => {
    const value = String(text ?? '').trim()
    if (value) sources.push({ source, text: value })
  }
  push('httpServer', entry?.httpServer)
  push('banner', entry?.banner)
  push('probeVersion', entry?.probeVersion)
  push('xRuntime', entry?.httpRuntime)
  push('xGenerator', entry?.httpGenerator)
  push('xAspNet', entry?.httpAspNet)
  push('tlsCert', [entry?.tlsSubject, entry?.tlsIssuer].filter(Boolean).join(' / '))
  return sources
}

/** 一个端口可能同时暴露多个可核对产品（如同端口有 nginx + Rails + Express），返回全部命中项。 */
function parseMappedFingerprints(entry) {
  const out = []
  const seen = new Set()
  const sources = fingerprintSources(entry)
  for (const rule of FINGERPRINT_RULES) {
    for (const { source, text } of sources) {
      const match = rule.re.exec(text)
      if (!match) continue
      const version = String(match[1]).replace(/[._-]+$/, '')
      const key = `${rule.ecosystem}:${rule.package}@${version}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({
        product: rule.product,
        ecosystem: rule.ecosystem,
        package: rule.package,
        version,
        attributionSource: source,
      })
    }
  }
  return out
}

function parseUnmappedFingerprints(entry) {
  const out = []
  const seen = new Set()
  const push = (label, category, source) => {
    const key = `${label}|${category}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ label, category, source })
  }
  for (const { source, text } of fingerprintSources(entry)) {
    if (source === 'xAspNet') {
      push(`ASP.NET ${text}`, 'no-osv-ecosystem', source)
      continue
    }
    for (const rule of FINGERPRINT_UNMAPPED_RULES) {
      const match = rule.re.exec(text)
      if (!match) continue
      const version = match[1] ? String(match[1]).replace(/[._-]+$/, '') : ''
      push(version ? `${rule.product} ${version}` : rule.product, rule.reason || 'no-osv-ecosystem', source)
    }
  }
  return out
}

/** 把扫描结果展开为 address|port 索引，便于对比与导出。 */
function flattenOpenPorts(results) {
  const map = new Map()
  for (const item of Array.isArray(results) ? results : []) {
    for (const port of Array.isArray(item?.ports) ? item.ports : []) {
      map.set(`${item.address}|${port.port}`, {
        name: String(item.name ?? item.address ?? ''),
        target: String(item.target ?? item.address ?? ''),
        address: String(item.address ?? ''),
        port: Number(port.port),
        protocol: String(port.protocol ?? ''),
        httpStatus: Number(port.httpStatus) || 0,
        httpServer: String(port.httpServer ?? ''),
        tlsSubject: String(port.tlsSubject ?? ''),
        tlsValidTo: String(port.tlsValidTo ?? ''),
        banner: String(port.banner ?? ''),
      })
    }
  }
  return map
}

function emptyAssetDiff() {
  return { baseline: false, previousAt: '', added: [], removed: [], changed: [], unchanged: 0 }
}

/** 对比上一次快照与本次扫描结果：新增端口、关闭端口、指纹/状态变化。 */
function diffAssetSnapshots(previous, currentResults) {
  const prevMap = flattenOpenPorts(previous?.results)
  const curMap = flattenOpenPorts(currentResults)
  const added = []
  const removed = []
  const changed = []
  let unchanged = 0
  for (const [key, entry] of curMap) {
    const before = prevMap.get(key)
    if (!before) {
      added.push(entry)
      continue
    }
    const changes = []
    for (const [field, label] of PORT_DIFF_FIELDS) {
      const oldValue = String(before[field] ?? '')
      const newValue = String(entry[field] ?? '')
      if (oldValue !== newValue) changes.push(`${label}：${oldValue || '（无）'} → ${newValue || '（无）'}`)
    }
    if (changes.length > 0) changed.push({ name: entry.name, address: entry.address, port: entry.port, changes })
    else unchanged += 1
  }
  for (const [key, entry] of prevMap) {
    if (!curMap.has(key)) removed.push(entry)
  }
  const byPort = (a, b) => a.address.localeCompare(b.address) || a.port - b.port
  added.sort(byPort)
  removed.sort(byPort)
  changed.sort(byPort)
  return { baseline: false, previousAt: String(previous?.finishedAt ?? ''), added, removed, changed, unchanged }
}

function assetHistoryFile(scopePath) {
  const base =
    basename(scopePath)
      .replace(/\.[^.]+$/, '')
      .replace(/[^A-Za-z0-9._-]+/g, '_')
      .slice(0, 40) || 'scope'
  const digest = createHash('sha256').update(resolve(scopePath)).digest('hex').slice(0, 10)
  return join(dirname(scopePath), ASSET_HISTORY_DIR, `${base}-${digest}.json`)
}

async function readAssetHistory(file) {
  try {
    const data = JSON.parse(await readFile(file, 'utf8'))
    if (Array.isArray(data?.snapshots)) {
      return data.snapshots.filter(
        (item) => item && typeof item.finishedAt === 'string' && Array.isArray(item.results),
      )
    }
  } catch {
    // 尚无历史文件或内容损坏：按无历史处理
  }
  return []
}

async function appendAssetHistory(file, snapshot) {
  const list = await readAssetHistory(file)
  list.push(snapshot)
  await mkdir(dirname(file), { recursive: true })
  await writeFile(
    file,
    JSON.stringify({ version: 1, snapshots: list.slice(-ASSET_HISTORY_LIMIT) }, null, 2),
    'utf8',
  )
  return list.length
}

/** 识别服务指纹并对能映射到 OSV 生态包的条目查询漏洞（含 EPSS/KEV 富化）。 */
async function checkAssetFingerprints(results, outerSignal) {
  const checks = []
  const unmapped = []
  const unmappedSeen = new Set()
  const pushUnmapped = (where, label, category) => {
    const line = formatUnmappedEntry(where, label, category)
    if (unmappedSeen.has(line)) return
    unmappedSeen.add(line)
    unmapped.push(line)
  }
  const cache = new Map()
  for (const item of results) {
    for (const port of item.ports) {
      const where = `${item.name}（${item.address}:${port.port}）`
      // 通道 3：本机二进制归属优先（有确切的进程/文件版本时不再依赖响应头）
      const local = parseLocalFingerprint(port)
      if (local && (local.kind === 'no-intel-source' || local.kind === 'local-binary')) {
        pushUnmapped(where, local.label, local.kind)
      }
      const mappedList = parseMappedFingerprints(port)
      for (const mapped of mappedList) {
        if (checks.length >= ASSET_MAX_FINGERPRINT_CHECKS) {
          pushUnmapped(where, `${mapped.product} ${mapped.version}`, 'budget-exceeded')
          continue
        }
        let vulns = []
        let error = ''
        try {
          const key = `${mapped.ecosystem}:${mapped.package}@${mapped.version}`
          if (!cache.has(key)) {
            cache.set(key, queryOsvVulns(mapped.ecosystem, mapped.package, mapped.version, outerSignal))
          }
          vulns = (await cache.get(key)).map((vuln) => ({
            ...vuln,
            aliases: [...vuln.aliases],
            cves: [...vuln.cves],
            fixed: [...vuln.fixed],
          }))
        } catch (err) {
          error = err?.message ?? String(err)
        }
        const sorted = sortVulns(vulns)
        const severity =
          sorted.length === 0
            ? 'NONE'
            : sorted.reduce(
                (top, vuln) => ((SEVERITY_RANK[vuln.severity] ?? 0) > (SEVERITY_RANK[top] ?? 0) ? vuln.severity : top),
                'UNKNOWN',
              )
        const top = topEpss(sorted)
        checks.push({
          name: item.name,
          address: item.address,
          port: port.port,
          product: mapped.product,
          ecosystem: mapped.ecosystem,
          package: mapped.package,
          version: mapped.version,
          attributionSource: mapped.attributionSource,
          severity,
          vulnCount: sorted.length,
          kevCount: sorted.filter((vuln) => vuln.inKev).length,
          maxEpss: top >= 0 ? top.toFixed(3) : '',
          vulns: sorted,
          error,
        })
      }
      // 已由本机开源组件归属交给 EOL 通道的（oss-eol），或 Windows 系统组件（os-component，由 OS EOL 覆盖），不再记入 OSV 未覆盖清单
      if (local && (local.kind === 'oss-eol' || local.kind === 'os-component')) continue
      const unmappedList = parseUnmappedFingerprints(port)
      for (const unm of unmappedList) {
        // 已经按版本识别为 Express 的端口不再重复报“Express 响应头不含版本”
        if (unm.label.startsWith('Express') && mappedList.some((entry) => entry.package === 'express')) continue
        pushUnmapped(where, unm.label, unm.category)
      }
      if (port.httpRuntime && !mappedList.some((entry) => entry.package === 'railties')) {
        pushUnmapped(where, 'Rails（X-Runtime 响应头存在，但未暴露可解析的版本号）', 'version-not-exposed')
      }
    }
  }
  const allVulns = checks.flatMap((check) => check.vulns)
  if (allVulns.length > 0) {
    try {
      await enrichVulns(allVulns, outerSignal)
    } catch {
      // EPSS/KEV 富化失败不阻断主流程
    }
    for (const check of checks) {
      check.kevCount = check.vulns.filter((vuln) => vuln.inKev).length
      const top = topEpss(check.vulns)
      check.maxEpss = top >= 0 ? top.toFixed(3) : ''
    }
  }
  return { checks, unmapped }
}

function describePortRef(item) {
  const extra = [item.protocol || 'tcp']
  if (item.httpStatus > 0) extra.push(`HTTP ${item.httpStatus}`)
  if (item.httpServer) extra.push(`Server=${item.httpServer}`)
  if (item.tlsSubject) extra.push(`TLS 证书 ${item.tlsSubject}（到期 ${item.tlsValidTo}）`)
  if (item.banner) extra.push(`横幅 ${item.banner}`)
  return `${item.name}（${item.address}）:${item.port}（${extra.join('，')}）`
}

function describeDiff(diff) {
  if (!diff) return ''
  if (diff.baseline) return '首次巡检，已建立基线快照。'
  if (!diff.previousAt) return ''
  const parts = []
  if (diff.added.length > 0) {
    parts.push(`新增开放端口 ${diff.added.length} 个（${diff.added.map(describePortRef).join('；')}）`)
  }
  if (diff.removed.length > 0) {
    parts.push(
      `关闭端口 ${diff.removed.length} 个（${diff.removed
        .map((item) => `${item.name}（${item.address}）:${item.port}`)
        .join('；')}）`,
    )
  }
  if (diff.changed.length > 0) {
    parts.push(
      `指纹或状态变化 ${diff.changed.length} 个（${diff.changed
        .map((item) => `${item.name}（${item.address}）:${item.port}：${item.changes.join('，')}`)
        .join('；')}）`,
    )
  }
  if (parts.length === 0) return `与上次巡检（${diff.previousAt}）相比无变化（${diff.unchanged} 个开放端口）。`
  return `与上次巡检（${diff.previousAt}）相比：${parts.join('；')}；其余 ${diff.unchanged} 个未变。`
}

function summarizeFingerprintChecks(checks, unmapped) {
  const parts = checks.map((check) => {
    const where = `${check.name}（${check.address}:${check.port}）`
    const via = check.attributionSource ? `，来源 ${check.attributionSource}` : ''
    if (check.error) {
      return `${where}${check.product} ${check.version}（${check.ecosystem} ${check.package}${via}）：OSV 查询失败（${cleanText(check.error, 80)}）`
    }
    if (check.vulnCount === 0) {
      return `${where}${check.product} ${check.version}（${check.ecosystem} ${check.package}${via}）：OSV 未查到公开已知漏洞`
    }
    const top = check.vulns
      .slice(0, 3)
      .map((vuln) => `${vuln.id}（${vulnTag(vuln)}）`)
      .join('；')
    return (
      `${where}${check.product} ${check.version}（${check.ecosystem} ${check.package}${via}）：命中 ${check.vulnCount} 条，最高 ${check.severity}` +
      (check.kevCount > 0 ? `，KEV 已利用 ${check.kevCount} 条` : '') +
      (check.maxEpss ? `，最高 EPSS ${check.maxEpss}` : '') +
      `；前 ${Math.min(3, check.vulnCount)} 条：${top}`
    )
  })
  const head =
    parts.length > 0
      ? `服务指纹 OSV 核对：${parts.join('；')}。`
      : '服务指纹 OSV 核对：未识别到可映射到 OSV 生态包的服务指纹。'
  const categoryCounts = {}
  for (const line of unmapped) {
    const match = /\[([a-z-]+)\]$/.exec(line)
    if (match) categoryCounts[match[1]] = (categoryCounts[match[1]] ?? 0) + 1
  }
  const categoryText = Object.entries(categoryCounts)
    .map(([key, count]) => `${key} ${count}`)
    .join(' / ')
  const tail =
    (unmapped.length > 0
      ? `未纳入核对 ${unmapped.length} 条${categoryText ? `（按原因分类：${categoryText}）` : ''}：${unmapped.join('；')}。`
      : '') +
    '未纳入核对按原因分类标注（no-osv-ecosystem / version-not-exposed / no-intel-source / budget-exceeded / local-binary），未纳入核对不等于安全；指纹版本来自响应头/横幅或本机文件版本，可能被改写、缺失或与底层组件不一致，命中结果需人工确认；未命中不等于安全。'
  return head + tail
}

// ---------- 配置与暴露面风险识别、生命周期（EOL）核对 ----------

const EOL_API_BASE = 'https://endoflife.date/api'
const EOL_TIMEOUT_MS = 10000
const EOL_TTL_MS = 24 * 60 * 60 * 1000
const EOL_SOON_DAYS = 90
const ASSET_MAX_EOL_CHECKS = 60

// 已在 endoflife.date 实测存在的 slug 白名单（selftest 会断言 EOL_RULES 的 slug 全部包含于此，防止误加 java/iis 之类 404 slug）
export const VERIFIED_EOL_SLUGS = [
  'windows', 'windows-server', 'ubuntu', 'debian', 'mysql', 'postgresql', 'redis', 'mongodb', 'elasticsearch',
  'nodejs', 'python', 'nginx', 'apache-http-server', 'php', 'openssl', 'docker-engine', 'rabbitmq', 'kafka',
  'consul', 'traefik', 'caddy', 'envoy', 'vault', 'gitlab', 'wordpress', 'drupal', 'joomla', 'tomcat', 'mssql',
  'mariadb', 'couchdb', 'haproxy', 'varnish', 'memcached', 'etcd', 'prometheus', 'grafana', 'zookeeper', 'spark',
  'hadoop', 'golang', 'ruby', 'perl', 'erlang', 'elixir', 'dotnet', 'symfony', 'laravel', 'rails', 'django',
  'spring-boot', 'spring-framework', 'struts', 'jenkins', 'git', 'jira', 'confluence',
]

// 能确定对应 endoflife.date 产品的指纹（响应头/横幅/探针版本里带版本号的产品）
export const EOL_RULES = [
  { re: /nginx\/([0-9][0-9A-Za-z._-]*)/i, product: 'nginx', slug: 'nginx' },
  { re: /Apache\/([0-9][0-9A-Za-z._-]*)/i, product: 'Apache HTTP Server', slug: 'apache-http-server' },
  { re: /PHP\/([0-9][0-9A-Za-z._-]*)/i, product: 'PHP', slug: 'php' },
  { re: /OpenSSL\/([0-9][0-9A-Za-z._-]*)/i, product: 'OpenSSL', slug: 'openssl' },
  { re: /\bDocker\/([0-9][0-9A-Za-z._-]*)/i, product: 'Docker Engine', slug: 'docker-engine' },
  { re: /\bTomcat\/([0-9][0-9A-Za-z._-]*)/i, product: 'Apache Tomcat', slug: 'tomcat' },
  { re: /\bDocker Engine[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Docker Engine', slug: 'docker-engine' },
  { re: /\bRedis[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Redis', slug: 'redis' },
  { re: /redis_version:([0-9][0-9A-Za-z._-]*)/i, product: 'Redis', slug: 'redis' },
  { re: /\bMongoDB[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'MongoDB', slug: 'mongodb' },
  { re: /\bElasticsearch[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Elasticsearch', slug: 'elasticsearch' },
  { re: /\bMemcached[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Memcached', slug: 'memcached' },
  { re: /\bMySQL[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'MySQL', slug: 'mysql' },
  { re: /\bMariaDB[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'MariaDB', slug: 'mariadb' },
  { re: /\bPostgreSQL[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'PostgreSQL', slug: 'postgresql' },
  { re: /\bRabbitMQ[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'RabbitMQ', slug: 'rabbitmq' },
  { re: /\bKafka[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Apache Kafka', slug: 'kafka' },
  { re: /\bTraefik[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Traefik', slug: 'traefik' },
  { re: /\bHAProxy[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'HAProxy', slug: 'haproxy' },
  { re: /\bEnvoy[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Envoy', slug: 'envoy' },
  { re: /\bConsul[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Consul', slug: 'consul' },
  { re: /\bVault[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Vault', slug: 'vault' },
  { re: /\bJenkins[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Jenkins', slug: 'jenkins' },
  { re: /\bGitLab[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'GitLab', slug: 'gitlab' },
  { re: /\bGrafana[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Grafana', slug: 'grafana' },
  { re: /\bPrometheus[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Prometheus', slug: 'prometheus' },
  { re: /\bNode\.?js[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Node.js', slug: 'nodejs' },
  { re: /\bGo[\/\s]+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/, product: 'Go', slug: 'golang' },
  { re: /\bRuby[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Ruby', slug: 'ruby' },
  { re: /\.NET[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: '.NET', slug: 'dotnet' },
  { re: /\bCaddy[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Caddy', slug: 'caddy' },
  { re: /\bRails[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Ruby on Rails', slug: 'rails' },
  { re: /\bDjango[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Django', slug: 'django' },
  { re: /\bSpring Boot[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Spring Boot', slug: 'spring-boot' },
  { re: /^(?:X-Generator:\s*)?WordPress[\/\s:]*v?([0-9][0-9A-Za-z._-]*)/i, product: 'WordPress', slug: 'wordpress' },
  { re: /^(?:X-Generator:\s*)?Drupal[\/\s:]*v?([0-9][0-9A-Za-z._-]*)/i, product: 'Drupal', slug: 'drupal' },
  { re: /^(?:X-Generator:\s*)?Joomla!?[\/\s:]*(?:version\s*)?v?([0-9][0-9A-Za-z._-]*)/i, product: 'Joomla', slug: 'joomla' },
]

// 常见但 endoflife.date 未收录的产品：明确说明未判断，而不是静默跳过
const EOL_UNSUPPORTED_RULES = [
  { re: /OpenSSH[_-]([0-9][0-9A-Za-z._-]*)/i, product: 'OpenSSH', reason: 'endoflife.date 未收录该产品周期数据' },
  { re: /openresty\/([0-9][0-9A-Za-z._-]*)/i, product: 'OpenResty', reason: 'endoflife.date 未收录该产品周期数据' },
  { re: /Microsoft-IIS\/([0-9][0-9A-Za-z._-]*)/i, product: 'Microsoft IIS', reason: 'endoflife.date 未收录该产品周期数据' },
  { re: /\bJava[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Java', reason: 'endoflife.date 无 java / openjdk 周期（已实测 404）' },
  { re: /\bMicrosoft Exchange[\/\s]+v?([0-9][0-9A-Za-z._-]*)/i, product: 'Microsoft Exchange', reason: 'endoflife.date 未收录该产品周期数据' },
]

const eolCycleCache = new Map()

/** 拉取并缓存 endoflife.date 的产品周期列表（内存 + 临时目录，24h）。 */
async function loadEolCycles(slug, outerSignal) {
  const now = Date.now()
  const cached = eolCycleCache.get(slug)
  if (cached && now - cached.fetchedAt < EOL_TTL_MS) return cached.cycles
  const cachePath = join(tmpdir(), `dsh-plugin-vuln-hunter-eol-${slug}.json`)
  let stale = null
  try {
    const parsed = JSON.parse(await readFile(cachePath, 'utf8'))
    if (Array.isArray(parsed?.cycles) && typeof parsed?.fetchedAt === 'number') {
      if (now - parsed.fetchedAt < EOL_TTL_MS) {
        eolCycleCache.set(slug, { cycles: parsed.cycles, fetchedAt: parsed.fetchedAt })
        return parsed.cycles
      }
      stale = parsed.cycles
    }
  } catch {
    // 无本地缓存，继续在线获取
  }
  try {
    const timeout = AbortSignal.timeout(EOL_TIMEOUT_MS)
    const signal = outerSignal ? AbortSignal.any([outerSignal, timeout]) : timeout
    const response = await fetch(`${EOL_API_BASE}/${slug}.json`, { signal })
    if (!response.ok) throw new Error(`endoflife.date 返回 HTTP ${response.status}`)
    const data = await response.json()
    const cycles = (Array.isArray(data) ? data : [])
      .filter((item) => item && typeof item.cycle === 'string' && item.cycle.trim())
      .map((item) => ({
        cycle: String(item.cycle),
        releaseDate: String(item.releaseDate ?? ''),
        eol: item.eol === false ? '' : item.eol === true ? 'eol' : String(item.eol ?? ''),
        latest: String(item.latest ?? ''),
        latestReleaseDate: String(item.latestReleaseDate ?? ''),
        extendedSupport:
          item.extendedSupport === false || item.extendedSupport === undefined || item.extendedSupport === null
            ? ''
            : item.extendedSupport === true
              ? 'eol'
              : String(item.extendedSupport),
        lts: item.lts === true,
      }))
    if (cycles.length === 0) throw new Error('endoflife.date 周期数据为空')
    eolCycleCache.set(slug, { cycles, fetchedAt: now })
    writeFile(cachePath, JSON.stringify({ fetchedAt: now, cycles }), 'utf8').catch(() => {})
    return cycles
  } catch (error) {
    if (stale) {
      // 过期缓存只做短期兜底：10 分钟后再尝试在线刷新，避免长时间停留在旧数据上
      eolCycleCache.set(slug, { cycles: stale, fetchedAt: now - EOL_TTL_MS + 10 * 60 * 1000 })
      return stale
    }
    throw error
  }
}

function parseVersionParts(version) {
  const match = /^(\d+(?:\.\d+)*)(.*)$/.exec(String(version ?? '').trim())
  if (!match) return null
  return {
    nums: match[1].split('.').map((part) => Number(part)),
    suffix: match[2].toLowerCase(),
  }
}

/** 在周期列表中按“最长数字前缀”匹配版本（1.18.0 → 1.18；1.1.1k → 1.1.1；24.0.7 → 24.0）。 */
export function matchEolCycle(cycles, version) {
  const parsed = parseVersionParts(version)
  if (!parsed) return null
  for (let n = parsed.nums.length; n >= 1; n -= 1) {
    const candidate = parsed.nums.slice(0, n).join('.')
    const hit = cycles.find((item) => item.cycle === candidate)
    if (hit) return hit
  }
  return null
}

function compareVersions(a, b) {
  const left = parseVersionParts(a)
  const right = parseVersionParts(b)
  if (!left || !right) return 0
  const length = Math.max(left.nums.length, right.nums.length)
  for (let i = 0; i < length; i += 1) {
    const x = left.nums[i] ?? 0
    const y = right.nums[i] ?? 0
    if (x !== y) return x < y ? -1 : 1
  }
  if (left.suffix === right.suffix) return 0
  return left.suffix < right.suffix ? -1 : 1
}

function eolStatusLabel(status) {
  if (status === 'eol') return '已停止维护（EOL）'
  if (status === 'eol-soon') return `即将停止维护（${EOL_SOON_DAYS} 天内）`
  if (status === 'supported') return '仍在支持期'
  if (status === 'unknown') return '未匹配到版本周期'
  return '查询失败'
}

/** EOL 提取使用的文本源（响应头/横幅/协议只读探针版本/生成器头/运行时头）。 */
function eolTextSources(port) {
  return [port?.httpServer, port?.banner, port?.probeVersion, port?.httpGenerator, port?.httpRuntime]
    .map((value) => String(value ?? '').trim())
    .filter(Boolean)
}

/** 识别端口指纹中的产品版本并核对 endoflife.date 生命周期。单次最多核对 60 个指纹。 */
async function checkAssetEol(results, outerSignal) {
  const checks = []
  const unsupported = []
  const unsupportedSeen = new Set()
  const unknown = []
  const unknownSeen = new Set()
  const cache = new Map()
  const todayStr = new Date().toISOString().slice(0, 10)
  const pushNote = (list, seen, note) => {
    if (seen.has(note)) return
    seen.add(note)
    list.push(note)
  }
  const runCheck = async (item, port, rule, version) => {
    if (checks.length >= ASSET_MAX_EOL_CHECKS) {
      pushNote(
        unsupported,
        unsupportedSeen,
        `${item.name}（${item.address}:${port.port}）${rule.product} ${version}：超出单次生命周期核对上限（${ASSET_MAX_EOL_CHECKS}），未查询`,
      )
      return
    }
    let cycles = null
    let error = ''
    try {
      if (!cache.has(rule.slug)) cache.set(rule.slug, loadEolCycles(rule.slug, outerSignal))
      cycles = await cache.get(rule.slug)
    } catch (err) {
      error = err?.message ?? String(err)
    }
    const baseCheck = {
      name: item.name,
      address: item.address,
      port: port.port,
      product: rule.product,
      slug: rule.slug,
      version,
      cycle: '',
      status: 'error',
      eolDate: '',
      extendedSupport: '',
      latest: '',
      latestReleaseDate: '',
      outdated: false,
      error,
      os: false,
    }
    if (!cycles) {
      checks.push(baseCheck)
      return
    }
    const cycle = matchEolCycle(cycles, version)
    if (!cycle) {
      checks.push({ ...baseCheck, status: 'unknown', error: '' })
      pushNote(
        unknown,
        unknownSeen,
        `${item.name}（${item.address}:${port.port}）${rule.product} ${version}：未匹配到 endoflife.date 版本周期（可能版本过旧或格式不受支持）`,
      )
      return
    }
    let status = 'supported'
    let eolDate = ''
    if (cycle.eol === 'eol') {
      status = 'eol'
    } else if (cycle.eol) {
      eolDate = cycle.eol
      if (/^\d{4}-\d{2}-\d{2}$/.test(eolDate)) {
        if (eolDate <= todayStr) status = 'eol'
        else {
          const daysLeft = Math.round(
            (Date.parse(`${eolDate}T00:00:00Z`) - Date.parse(`${todayStr}T00:00:00Z`)) / 86400000,
          )
          if (daysLeft <= EOL_SOON_DAYS) status = 'eol-soon'
        }
      }
    }
    const outdated = Boolean(cycle.latest && compareVersions(version, cycle.latest) < 0)
    checks.push({
      ...baseCheck,
      cycle: cycle.cycle,
      status,
      eolDate,
      extendedSupport: cycle.extendedSupport ?? '',
      latest: cycle.latest,
      latestReleaseDate: cycle.latestReleaseDate,
      outdated,
      error: '',
    })
  }

  for (const item of results) {
    for (const port of item.ports) {
      const sources = eolTextSources(port)
      const matchedList = []
      const seenKey = new Set()
      for (const rule of EOL_RULES) {
        let version = ''
        for (const text of sources) {
          const hit = rule.re.exec(text)
          if (hit) {
            version = hit[1].replace(/[._-]+$/, '')
            break
          }
        }
        if (!version) continue
        const key = `${rule.slug}|${version}`
        if (seenKey.has(key)) continue
        seenKey.add(key)
        matchedList.push({ rule, version })
      }
      // 通道 3：本机二进制版本作为 EOL 输入（不与响应头重复）
      const local = parseLocalFingerprint(port)
      if (local && local.kind === 'oss-eol') {
        if (!local.slug) {
          pushNote(
            unsupported,
            unsupportedSeen,
            `${item.name}（${item.address}:${port.port}）${local.product}${local.version ? ` ${local.version}` : ''}（本机进程 ${local.processName || 'unknown'}）：endoflife.date 未收录该产品周期数据，未判断生命周期`,
          )
        } else if (!local.version) {
          pushNote(
            unknown,
            unknownSeen,
            `${item.name}（${item.address}:${port.port}）${local.product}（本机进程 ${local.processName || 'unknown'}）：本机二进制未提供可识别版本号，未匹配生命周期周期`,
          )
        } else {
          const key = `${local.slug}|${local.version}`
          if (!seenKey.has(key)) {
            seenKey.add(key)
            matchedList.push({ rule: { product: local.product, slug: local.slug }, version: local.version })
          }
        }
      }
      for (const { rule, version } of matchedList) await runCheck(item, port, rule, version)
      if (matchedList.length > 0) continue
      for (const rule of EOL_UNSUPPORTED_RULES) {
        let product = ''
        let version = ''
        for (const text of sources) {
          const hit = rule.re.exec(text)
          if (hit) {
            product = rule.product
            version = hit[1] ? hit[1].replace(/[._-]+$/, '') : ''
            break
          }
        }
        if (!product) continue
        pushNote(
          unsupported,
          unsupportedSeen,
          `${item.name}（${item.address}:${port.port}）${product}${version ? ` ${version}` : ''}：${rule.reason || 'endoflife.date 未收录该产品'}，未判断生命周期（请以发行版/厂商的安全支持周期为准）`,
        )
        break
      }
    }
  }
  return { checks, unsupported, unknown }
}

/** 本机操作系统生命周期核对（Windows / Ubuntu / Debian）；无法判断时写入 unknown，不猜测。 */
async function checkOsEol(rawOs, outerSignal) {
  const os = normalizeOsInfo(rawOs)
  if (!os) return { checks: [], unknown: [] }
  const todayStr = new Date().toISOString().slice(0, 10)
  let slug = ''
  if (os.family === 'windows') slug = 'windows'
  else if (os.family === 'linux' && ['ubuntu', 'debian'].includes(os.id)) slug = os.id
  if (!slug) {
    return {
      checks: [],
      unknown: [`本机操作系统 ${os.label}：endoflife.date 未收录该发行版（仅支持 Windows / Ubuntu / Debian），未判断生命周期`],
    }
  }
  let cycles
  try {
    cycles = await loadEolCycles(slug, outerSignal)
  } catch (error) {
    return {
      checks: [
        {
          name: '本机操作系统',
          address: 'local',
          port: 0,
          product: os.label,
          slug,
          version: os.version,
          cycle: '',
          status: 'error',
          eolDate: '',
          extendedSupport: '',
          latest: '',
          latestReleaseDate: '',
          outdated: false,
          error: String(error?.message ?? error),
          os: true,
        },
      ],
      unknown: [],
    }
  }
  const cycle = matchOsEolCycle(slug, cycles, os)
  if (!cycle) {
    return {
      checks: [],
      unknown: [`本机操作系统 ${os.label}（版本 ${os.version || '未知'}）：未匹配到 endoflife.date 版本周期，未判断生命周期`],
    }
  }
  let status = 'supported'
  let eolDate = ''
  if (cycle.eol === 'eol') {
    status = 'eol'
  } else if (cycle.eol) {
    eolDate = cycle.eol
    if (/^\d{4}-\d{2}-\d{2}$/.test(eolDate)) {
      if (eolDate <= todayStr) status = 'eol'
      else {
        const daysLeft = Math.round((Date.parse(`${eolDate}T00:00:00Z`) - Date.parse(`${todayStr}T00:00:00Z`)) / 86400000)
        if (daysLeft <= EOL_SOON_DAYS) status = 'eol-soon'
      }
    }
  }
  const outdated = Boolean(cycle.latest && os.version && compareVersions(os.version, cycle.latest) < 0)
  return {
    checks: [
      {
        name: '本机操作系统',
        address: 'local',
        port: 0,
        product: os.label,
        slug,
        version: os.version,
        cycle: cycle.cycle,
        status,
        eolDate,
        extendedSupport: cycle.extendedSupport ?? '',
        latest: cycle.latest,
        latestReleaseDate: cycle.latestReleaseDate,
        outdated,
        error: '',
        os: true,
      },
    ],
    unknown: [],
  }
}

const RISK_LEVEL_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
const RISK_LEVEL_LABEL = { critical: '紧急', high: '高', medium: '中', low: '低', info: '提示' }
const RISK_CATEGORY_LABEL = {
  tls: 'TLS 配置',
  cert: '证书',
  headers: '安全响应头',
  service: '服务暴露',
  port: '敏感端口',
  eol: '生命周期',
  scope: '范围缺口',
  coverage: '监听面覆盖',
}
const WEAK_TLS_PROTOCOLS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'])
const WEAK_CIPHER_RE = /(RC4|3DES|(^|[-_])DES([-_]|$)|DES40|EXPORT|NULL|(^|[-_])MD5([-_]|$)|ANON|ADH|AECDH)/i

// 常见敏感/高危服务默认端口（仅用于提示；是否为该服务仍以响应头/横幅为准）
const SENSITIVE_SERVICE_PORTS = {
  23: 'Telnet',
  445: 'SMB 文件共享',
  1433: 'SQL Server',
  1521: 'Oracle 数据库',
  2181: 'ZooKeeper',
  2375: 'Docker Remote API（明文）',
  2376: 'Docker Remote API（TLS）',
  2379: 'etcd',
  3306: 'MySQL',
  3389: 'RDP 远程桌面',
  5432: 'PostgreSQL',
  5601: 'Kibana',
  5900: 'VNC 远程桌面',
  5901: 'VNC 远程桌面',
  5984: 'CouchDB',
  6379: 'Redis',
  9200: 'Elasticsearch',
  10250: 'kubelet API',
  11211: 'Memcached',
  15672: 'RabbitMQ 管理界面',
  27017: 'MongoDB',
  27018: 'MongoDB',
}

function isWeakCipherSuite(cipher) {
  return WEAK_CIPHER_RE.test(String(cipher || ''))
}

/** 仅根据 HTTP 响应头/横幅判断是否为常见的高危暴露服务；不发送任何认证或业务命令。 */
function detectExposedService(entry) {
  const http = String(entry.httpServer || '')
  const banner = String(entry.banner || '')
  const port = Number(entry.port)
  const plain = entry.protocol !== 'https'
  // VNC 服务在 TCP 连接建立后会主动发送 RFB 协议握手横幅，与端口号无关（例如 16900 等自定义端口）
  if (/^RFB \d{3}\.\d{3}/i.test(banner.trim())) {
    return {
      service: 'VNC 远程桌面',
      level: 'high',
      detail:
        '收到 RFB（VNC）协议握手横幅（未做任何口令尝试）。VNC 若暴露在公网或缺乏访问控制，容易被暴力破解或绕过认证；建议仅允许内网/跳板机访问、启用强口令并走加密隧道（SSH/VPN），或关闭该端口。',
    }
  }
  if (/X-Elastic-Product:\s*Elasticsearch/i.test(http) || /\bElasticsearch\b/i.test(http)) {
    return {
      service: 'Elasticsearch',
      level: plain ? 'high' : 'medium',
      detail:
        '检测到 Elasticsearch 响应头（未做任何认证探测）。未授权访问可能导致索引数据泄露或被写入，建议启用认证、绑定内网并通过防火墙限制来源。',
    }
  }
  if (/\bDocker\/\d/i.test(http) || /Api-Version:\s*\d/i.test(http)) {
    return {
      service: 'Docker Remote API',
      level: plain ? 'high' : 'medium',
      detail: plain
        ? '检测到 Docker Remote API 响应头（未做任何认证尝试）。明文 Docker API 暴露可被直接用于管理容器与宿主机目录，建议仅监听本机/内网、启用 TLS 双向认证或通过防火墙限制来源。'
        : '检测到 Docker Remote API 响应头（TLS）。请确认已启用客户端证书双向认证，并限制来源网络。',
    }
  }
  if (/^-ERR\b|^-NOAUTH\b|^-DENIED\b|^-WRONGPASS\b|unknown command 'HEAD'/i.test(banner)) {
    return {
      service: 'Redis（或兼容服务）',
      level: 'high',
      detail:
        '收到 Redis 风格错误横幅（未发送任何业务命令）。未设置认证的 Redis 暴露可被读取/篡改数据，建议开启 requirepass/ACL、绑定内网并限制来源。',
    }
  }
  if (/MongoDB|native driver port|wire protocol/i.test(banner)) {
    return {
      service: 'MongoDB',
      level: 'high',
      detail:
        '收到 MongoDB 原生端口的 HTTP 提示横幅（未发送任何数据库命令）。未启用认证的 MongoDB 暴露会导致数据泄露，建议启用认证、绑定内网并限制来源。',
    }
  }
  if (port === 11211 && /^(ERROR|CLIENT_ERROR|SERVER_ERROR)/.test(banner)) {
    return {
      service: 'Memcached',
      level: 'high',
      detail:
        '收到 Memcached 错误响应（未发送任何缓存命令）。Memcached 无认证机制，暴露可能导致缓存数据泄露或被投毒，建议绑定内网并限制来源。',
    }
  }
  return null
}

/** 汇总单个开放端口的配置与暴露面风险。公网目标、全网卡监听与仅回环监听会按暴露面政策调整等级（见 README）。 */
export function collectPortRisks(item, port) {
  const risks = []
  const base = { name: item.name, address: item.address, port: port.port }
  const isPublic = item?.isPublic === true
  const add = (category, level, title, detail) => risks.push({ ...base, category, level, title, detail })
  const bind = String(port?.bind || '')
  const processInfo = port?.processName
    ? `本机监听归属：进程 ${port.processName}${port.service ? `（服务 ${port.service}）` : ''}${bind ? `，绑定 ${bind}` : ''}${port.exePath ? `，路径 ${port.exePath}` : ''}。`
    : ''
  const loopbackNote = '仅绑定 127.0.0.1（回环地址），非网络暴露面，不构成对外暴露；如需对外提供服务请复核绑定。'
  if (port.tlsProtocol && WEAK_TLS_PROTOCOLS.has(port.tlsProtocol)) {
    add(
      'tls',
      isPublic ? 'critical' : 'high',
      `TLS 协议版本过旧（${port.tlsProtocol}${isPublic ? '，公网' : ''}）`,
      `本次握手协商出的 TLS 协议为 ${port.tlsProtocol}，属于已被淘汰的协议版本，建议禁用 TLS 1.0/1.1，仅保留 TLS 1.2 及以上。${
        isPublic ? '该目标位于公网地址，旧协议可被互联网直接利用，风险等级上调为紧急。' : ''
      }${port.tlsOnly === 'legacy' ? ' 该服务只能通过旧协议握手（现代 TLS 1.2/1.3 协商失败），说明其 TLS 配置严重过旧。' : ''}`,
    )
  }
  const tlsProbe = port.tlsProbe
  if (tlsProbe) {
    const negotiated = tlsProbe.negotiated || port.tlsProtocol || ''
    for (const [stateKey, label, code] of [
      ['tls11', 'TLS 1.1', 'TLSv1.1'],
      ['tls10', 'TLS 1.0', 'TLSv1'],
    ]) {
      if (tlsProbe[stateKey] !== 'enabled') continue
      if (negotiated === code) continue // 正常协商已报告该版本，避免重复
      add(
        'tls',
        isPublic ? 'critical' : 'high',
        `TLS ${label.replace('TLS ', '')} 仍启用${isPublic ? '（公网）' : ''}`,
        `通过锁定版本（${code}）的只读握手探测（客户端显式放开旧协议 @SECLEVEL=0），服务器接受了 ${label} 协商。建议在服务器配置中禁用 TLS 1.0/1.1，仅保留 TLS 1.2 及以上。${
          isPublic ? '该目标位于公网地址，旧协议可被互联网直接利用，风险等级上调为紧急。' : ''
        }`,
      )
    }
  }
  if (port.tlsCipher && isWeakCipherSuite(port.tlsCipher)) {
    add(
      'tls',
      isPublic ? 'high' : 'medium',
      `TLS 弱加密套件（${port.tlsCipher}${isPublic ? '，公网' : ''}）`,
      `本次握手协商出的加密套件为 ${port.tlsCipher}，属于弱套件，建议在服务器配置中禁用 RC4/3DES/DES/EXPORT/NULL/MD5 等套件。${
        isPublic ? '该目标位于公网地址，风险等级上调为高。' : ''
      }`,
    )
  }
  if (port.tlsValidTo) {
    if (port.tlsDaysLeft < 0) {
      add(
        'cert',
        'high',
        '证书已过期',
        `证书已于 ${port.tlsValidTo} 过期（${Math.abs(port.tlsDaysLeft)} 天前），请尽快续期或更换证书。`,
      )
    } else if (port.tlsDaysLeft <= 30) {
      add('cert', 'medium', `证书即将到期（剩余 ${port.tlsDaysLeft} 天）`, `证书将于 ${port.tlsValidTo} 到期，建议提前安排续期。`)
    }
    if (port.tlsSubject && port.tlsIssuer && port.tlsSubject === port.tlsIssuer) {
      add(
        'cert',
        'low',
        '证书疑似自签名',
        `证书主题与签发者相同（${port.tlsSubject}），客户端可能无法信任；对外服务建议使用受信任 CA 签发的证书。`,
      )
    }
  }
  if (Array.isArray(port.missingSecurityHeaders) && port.missingSecurityHeaders.length > 0) {
    const missing = port.missingSecurityHeaders
    const important =
      missing.includes('Content-Security-Policy') || missing.includes('Strict-Transport-Security')
    add(
      'headers',
      important ? 'medium' : 'low',
      `缺少安全响应头（${missing.length} 项）`,
      `响应未设置：${missing.join('、')}。可通过反向代理或应用配置补齐；纯 API/静态资源服务影响较小，请结合实际评估。`,
    )
  }
  const exposed = detectExposedService(port)
  if (exposed) {
    // 全网卡监听的内网服务上调一档（例如 TLS 包装的 ES / Docker 原本为 medium → high）；回环监听保持原等级但注明非网络暴露面
    let level = isPublic ? 'critical' : exposed.level
    if (!isPublic && bind === 'all' && level === 'medium') level = 'high'
    const bindSuffix = bind === 'all' && !isPublic ? '（全网卡监听）' : ''
    add(
      'service',
      level,
      `疑似 ${exposed.service} 暴露${isPublic ? '（公网）' : bindSuffix}${port.processName ? `（进程 ${port.processName}）` : ''}`,
      `${exposed.detail}${processInfo ? ` ${processInfo}` : ''}${bind === 'loopback' ? ` ${loopbackNote}` : ''}${
        isPublic
          ? ' 该目标位于公网地址，服务可被互联网直接访问，风险等级上调为紧急。'
          : bind === 'all'
            ? ' 该服务绑定全网卡（0.0.0.0/::），可被同网段主机直接访问，请确认访问控制。'
            : ''
      }`,
    )
  } else if (SENSITIVE_SERVICE_PORTS[port.port]) {
    let level = isPublic ? 'medium' : 'info'
    if (bind === 'loopback') level = 'info'
    else if (bind === 'all') level = isPublic ? 'critical' : 'high'
    const suffix = bind === 'loopback' ? '，仅本机回环' : isPublic ? '（公网）' : bind === 'all' ? '（全网卡监听）' : ''
    add(
      'port',
      level,
      `敏感端口开放（常用作 ${SENSITIVE_SERVICE_PORTS[port.port]}${suffix}）${port.processName ? `（进程 ${port.processName}）` : ''}`,
      `端口 ${port.port} 是 ${SENSITIVE_SERVICE_PORTS[port.port]} 的常用端口，本次未能从响应头/横幅确认服务，请人工核实该端口用途与访问控制。${
        processInfo ? ` ${processInfo}` : ''
      }${bind === 'loopback' ? ` ${loopbackNote}` : ''}${
        isPublic
          ? ' 该目标位于公网地址，互联网可直接访问该端口，风险等级上调为中甚至紧急，请尽快确认服务类型并限制来源。'
          : bind === 'all'
            ? ' 该端口监听全网卡（0.0.0.0/::），同网段主机可直接访问；如非必要请改为仅监听回环/内网并配置防火墙。'
            : ''
      }`,
    )
  } else if (bind === 'loopback') {
    add(
      'port',
      'info',
      `回环端口开放（仅本机 127.0.0.1，非网络暴露面）${port.processName ? `（进程 ${port.processName}）` : ''}`,
      `端口 ${port.port}${port.processName ? ` 由进程 ${port.processName} 监听，` : ' '}仅绑定回环地址，非网络暴露面，不构成对外暴露，无需按对外暴露处理；如需对外提供服务请复核绑定。`,
    )
  }
  return risks
}

/** 把未授权/未扫描的公网目标（范围缺口）也汇总进风险列表，确保绝不被忽略。 */
function gapRisks(scopeGaps) {
  return (Array.isArray(scopeGaps) ? scopeGaps : []).map((gap) => ({
    name: gap.name,
    address: gap.address,
    port: 0,
    category: 'scope',
    level: gap.level === 'critical' ? 'critical' : 'high',
    title: gap.title,
    detail: gap.detail,
  }))
}

function eolRisks(eolChecks, options = {}) {
  const risks = []
  const publicHost = options.publicHost === true
  for (const check of eolChecks) {
    if (!check || check.error) continue
    const base = { name: check.name, address: check.address, port: check.port, category: 'eol' }
    const esu =
      check.extendedSupport && /^\d{4}-\d{2}-\d{2}$/.test(check.extendedSupport)
        ? check.extendedSupport
        : ''
    if (check.status === 'eol') {
      if (check.os) {
        risks.push({
          ...base,
          level: publicHost ? 'critical' : 'high',
          title: `本机操作系统 ${check.product} 已停止维护（EOL）`,
          detail:
            `本机操作系统 ${check.product}（周期 ${check.cycle}，版本 ${check.version}）已于 ${check.eolDate || '较早时间'} 停止常规支持，不再获得常规安全更新` +
            `${esu ? `，扩展支持（ESU/扩展安全更新）至 ${esu}` : ''}。操作系统过旧会放大其上所有服务的风险，请尽快规划升级到受支持版本` +
            `${check.latest ? `（该周期最新为 ${check.latest}）` : ''}${esu ? `，或在升级前购买/启用 ESU 至 ${esu}` : ''}。` +
            (publicHost ? ' 本次授权范围包含公网/对外服务宿主机，风险等级上调为紧急。' : ''),
        })
      } else {
        risks.push({
          ...base,
          level: 'medium',
          title: `${check.product} ${check.version} 已停止维护（EOL）`,
          detail: `${check.product} ${check.version}（周期 ${check.cycle}）已于 ${check.eolDate || '较早时间'} 停止维护，不再获得安全更新，建议升级到受支持的版本${
            check.latest ? `（该周期最新为 ${check.latest}）` : ''
          }${esu ? `；该周期扩展支持至 ${esu}` : ''}。`,
        })
      }
    } else if (check.status === 'eol-soon') {
      risks.push({
        ...base,
        level: check.os ? 'medium' : 'low',
        title: check.os ? `本机操作系统 ${check.product} 即将停止维护` : `${check.product} ${check.version} 即将停止维护`,
        detail: `${check.product}${check.version ? ` ${check.version}` : ''}（周期 ${check.cycle}）将于 ${check.eolDate} 停止维护，请提前规划升级${esu ? `；扩展支持至 ${esu}` : ''}。`,
      })
    }
    if (check.status !== 'unknown' && check.outdated && check.latest) {
      risks.push({
        ...base,
        level: 'info',
        title: check.os
          ? `本机操作系统 ${check.product} 低于周期最新版本 ${check.latest}`
          : `${check.product} ${check.version} 低于周期最新版本 ${check.latest}`,
        detail: `当前版本 ${check.version}，周期 ${check.cycle} 最新为 ${check.latest}${
          check.latestReleaseDate ? `（${check.latestReleaseDate}）` : ''
        }，建议升级到该周期最新补丁版本。`,
      })
    }
  }
  return risks
}

function sortRisks(risks) {
  return [...risks].sort(
    (a, b) =>
      (RISK_LEVEL_RANK[b.level] ?? 0) - (RISK_LEVEL_RANK[a.level] ?? 0) ||
      String(a.address).localeCompare(String(b.address)) ||
      Number(a.port) - Number(b.port) ||
      String(a.category).localeCompare(String(b.category)) ||
      String(a.title).localeCompare(String(b.title)),
  )
}

function summarizeRisks(risks) {
  const list = Array.isArray(risks) ? risks : []
  if (list.length === 0) return '配置与暴露面风险：未发现明显问题。'
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const risk of list) counts[risk.level] = (counts[risk.level] ?? 0) + 1
  const parts = []
  if (counts.critical > 0) parts.push(`紧急 ${counts.critical} 项`)
  for (const level of ['high', 'medium', 'low']) {
    if (counts[level] > 0) parts.push(`${RISK_LEVEL_LABEL[level]}风险 ${counts[level]} 项`)
  }
  if (counts.info > 0) parts.push(`提示 ${counts.info} 项`)
  const top = list
    .filter((risk) => risk.level === 'critical' || risk.level === 'high' || risk.level === 'medium')
    .slice(0, 5)
    .map((risk) => `${risk.title}（${risk.address}${risk.port ? `:${risk.port}` : ''}）`)
    .join('；')
  return `配置与暴露面风险：共 ${list.length} 项（${parts.join('、')}）${top ? `，优先关注：${top}` : ''}。`
}

function summarizeScopeGaps(scopeGaps) {
  const gaps = Array.isArray(scopeGaps) ? scopeGaps : []
  if (gaps.length === 0) return ''
  const shown = gaps
    .slice(0, 5)
    .map((gap) => `${gap.name}（${gap.target}）→ ${gap.address}${gap.reason === 'public-not-authorized' ? '，公网未授权' : ''}`)
    .join('；')
  return `范围缺口（未扫描）${gaps.length} 个：${shown}${gaps.length > 5 ? ` 等 ${gaps.length} 个` : ''}。`
}

function summarizeEol(eolChecks, eolUnsupported, eolUnknown = []) {
  const checks = Array.isArray(eolChecks) ? eolChecks : []
  const unsupported = Array.isArray(eolUnsupported) ? eolUnsupported : []
  const unknownList = Array.isArray(eolUnknown) ? eolUnknown : []
  if (checks.length === 0 && unsupported.length === 0 && unknownList.length === 0) return ''
  // 摘要优先展示已停止/即将停止/查询失败项，最多列 6 条，避免多端口时正文过长
  const rankOf = (check) =>
    check.status === 'eol' ? 0 : check.status === 'eol-soon' ? 1 : check.error ? 2 : check.status === 'unknown' ? 3 : 4
  const ordered = [...checks].sort((a, b) => rankOf(a) - rankOf(b))
  const shown = ordered.slice(0, 6)
  const parts = shown.map((check) => {
    const where = check.os ? '本机操作系统 ' : `${check.name}（${check.address}:${check.port}）`
    const nameText = check.os ? check.product : `${check.product} ${check.version}`
    if (check.error) return `${where}${nameText}：生命周期查询失败（${cleanText(check.error, 60)}）`
    if (check.status === 'unknown') return `${where}${nameText}：未匹配到 endoflife.date 版本周期`
    const esu = check.extendedSupport && /^\d{4}-\d{2}-\d{2}$/.test(check.extendedSupport) ? `，扩展支持至 ${check.extendedSupport}` : ''
    const label =
      check.status === 'eol'
        ? `已停止维护${check.eolDate ? `（${check.eolDate}）` : ''}${esu}`
        : check.status === 'eol-soon'
          ? `即将停止维护（${check.eolDate}）${esu}`
          : `仍在支持期${check.eolDate ? `（至 ${check.eolDate}）` : ''}`
    return `${where}${nameText}（周期 ${check.cycle}）：${label}${
      check.status !== 'eol' && check.outdated && check.latest ? `，低于周期最新版 ${check.latest}` : ''
    }`
  })
  const more = ordered.length > shown.length ? `…等 ${ordered.length} 项（完整列表见报告或 JSON 结果）` : ''
  const head = parts.length > 0 ? `生命周期（EOL）核对：${parts.join('；')}${more ? `；${more}` : ''}。` : ''
  const tail =
    (unsupported.length > 0
      ? `未纳入 EOL 核对：${unsupported.slice(0, 4).join('；')}${unsupported.length > 4 ? ` 等 ${unsupported.length} 项` : ''}。`
      : '') +
    (unknownList.length > 0
      ? `未判定 EOL：${unknownList.slice(0, 3).join('；')}${unknownList.length > 3 ? ` 等 ${unknownList.length} 项` : ''}。`
      : '')
  return head + tail
}

function describePortEntry(entry) {
  const parts = [`${entry.port} 端口（${entry.protocol}）`]
  if (entry.httpStatus > 0) parts.push(`HTTP ${entry.httpStatus}`)
  if (entry.httpServer) parts.push(`Server=${entry.httpServer}`)
  if (entry.tlsSubject) parts.push(`TLS 证书 ${entry.tlsSubject}（到期 ${entry.tlsValidTo}，剩 ${entry.tlsDaysLeft} 天）`)
  if (entry.httpStatus === 0 && entry.banner) parts.push(`横幅 ${entry.banner}`)
  if (entry.processName) parts.push(`进程 ${entry.processName}${entry.bind ? `（${entry.bind}）` : ''}`)
  if (entry.tlsOnly === 'legacy') parts.push('仅旧 TLS 协议可握手')
  if (entry.probeVersion) parts.push(`版本探针 ${entry.probeVersion}`)
  return parts.join('，')
}

function publicReasonLabel(reason) {
  if (reason === 'public-not-authorized') return '公网地址未授权'
  return reason || '未扫描'
}

function buildAssetMarkdown(result, trend = []) {
  const lines = []
  const scopeGaps = Array.isArray(result.scopeGaps) ? result.scopeGaps : []
  lines.push('# 授权资产扫描报告', '')
  lines.push(`- 授权范围：${result.scope}`)
  lines.push(`- 授权人/授权部门：${result.authorizedBy}`)
  lines.push(`- 授权编号：${result.authorizationRef}`)
  lines.push(`- 授权有效期：${result.validFrom} ~ ${result.validUntil}`)
  lines.push(`- 扫描时间：${result.startedAt} ~ ${result.finishedAt}`)
  lines.push(
    `- 扫描规模：${result.plannedHosts} 个目标，计划 ${result.plannedChecks} 次连接，实际执行 ${result.executedChecks} 次`,
  )
  if (scopeGaps.length > 0) lines.push(`- 范围缺口：${scopeGaps.length} 个目标未扫描（见下方“范围缺口”章节）`)
  if (result.localSurface?.requested) {
    lines.push(
      `- 本机监听面归属：${result.localSurface.available ? '已采集' : `未采集（${result.localSurface.reason || '采集失败'}）`}`,
    )
  }
  if (Array.isArray(result.deepProbes) && result.deepProbes.length > 0) {
    lines.push(`- 只读协议版本查询（deepProbe）：${result.deepProbes.length} 次（${result.deepProbes.join('；')}）`)
  }
  if (result.historyPath) lines.push(`- 巡检历史快照：\`${result.historyPath}\``)
  lines.push('')
  if (scopeGaps.length > 0) {
    lines.push('## 范围缺口（未扫描目标）', '')
    lines.push('> 以下目标登记在授权范围内，但因公网地址未获授权而没有扫描；若它们实际对公网开放，风险等级可能是紧急。', '')
    lines.push('| 目标 | 目标地址 | 解析/登记地址 | 原因 | 说明与处理建议 |')
    lines.push('| --- | --- | --- | --- | --- |')
    for (const gap of scopeGaps) {
      lines.push(
        `| ${mdCell(gap.name, 40)} | \`${gap.target}\` | \`${gap.address}\` | ${publicReasonLabel(gap.reason)} | ${mdCell(
          gap.detail,
          260,
        )} |`,
      )
    }
    lines.push('')
  }
  lines.push('## 开放端口总览', '')
  if (result.results.every((item) => item.ports.length === 0)) {
    lines.push('未发现开放端口。', '')
  } else {
    lines.push('| 目标 | 地址 | 公网地址 | 检查端口数 | 开放端口 |')
    lines.push('| --- | --- | --- | --- | --- |')
    for (const item of result.results) {
      lines.push(
        `| ${mdCell(item.name, 40)} | \`${item.address}\` | ${item.isPublic ? '是' : '否'} | ${item.checkedPorts} | ${
          item.ports.map((port) => port.port).join(', ') || '—'
        } |`,
      )
    }
    lines.push('')
    lines.push('## 端口与服务指纹', '')
    lines.push('| 目标 | 地址 | 端口 | 协议 | HTTP 状态 | Server / X-Powered-By | TLS 协议 / 套件 | TLS 证书主题 | 证书到期（剩余天数） | 缺失安全响应头 | 服务横幅 | 本机监听归属 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const item of result.results) {
      for (const port of item.ports) {
        const tlsSummary = [port.tlsProtocol, port.tlsCipher].filter(Boolean).join(' / ')
        const missingHeaders =
          Array.isArray(port.missingSecurityHeaders) && port.missingSecurityHeaders.length > 0
            ? port.missingSecurityHeaders.join('、')
            : port.httpStatus > 0
              ? '无'
              : '—'
        const localBits = []
        if (port.bind) localBits.push(port.bind)
        if (port.processName) localBits.push(`进程 ${port.processName}${port.service ? `（${port.service}）` : ''}`)
        if (port.exePath) localBits.push(`路径 ${port.exePath}`)
        if (port.fileVersion) localBits.push(`版本 ${port.fileVersion}`)
        if (port.tlsOnly === 'legacy') localBits.push('仅旧 TLS 协议')
        if (port.probeVersion) localBits.push(`探针 ${port.probeVersion}`)
        lines.push(
          `| ${mdCell(item.name, 40)} | \`${item.address}\` | ${port.port} | ${port.protocol} | ${
            port.httpStatus || '—'
          } | ${mdCell(port.httpServer || '—', 60)} | ${mdCell(tlsSummary || '—', 60)} | ${mdCell(
            port.tlsSubject || '—',
            60,
          )} | ${port.tlsValidTo ? `${port.tlsValidTo}（${port.tlsDaysLeft} 天）` : '—'} | ${mdCell(
            missingHeaders,
            80,
          )} | ${mdCell(port.banner || '—', 60)} | ${mdCell(localBits.join(' / ') || '—', 100)} |`,
        )
      }
    }
    lines.push('')
  }
  if (result.localSurface?.requested) {
    lines.push('## 本机监听面归属', '')
    const ls = result.localSurface
    if (!ls.available) {
      lines.push(`未采集本机监听面：${mdCell(ls.reason || '采集失败', 200)}。`, '')
    } else {
      const totals = ls.totals || {}
      lines.push(
        `- 采集来源：${ls.source === 'file' ? '本地导出文件' : '本机实时采集'}`,
        `- 监听端口（去重）：${totals.listeners ?? 0} 个（全网卡 ${totals.all ?? 0} / 指定地址 ${totals.specific ?? 0} / 回环 ${totals.loopback ?? 0}）`,
      )
      const gaps = Array.isArray(ls.gaps) ? ls.gaps : []
      if (gaps.length === 0) {
        lines.push('- 非回环监听端口均已包含在授权清单内。', '')
      } else {
        lines.push(
          `- 监听面大于授权清单：${gaps.length} 个非回环监听端口未纳入清单（仅提示，不会自动扫描清单外端口）：`,
          '',
          '| 端口 | 绑定 | 进程 | 服务 |',
          '| --- | --- | --- | --- |',
        )
        for (const gap of gaps.slice(0, 15)) {
          lines.push(`| ${gap.port} | ${gap.bind} | ${mdCell(gap.processName || '未知', 40)} | ${mdCell(gap.service || '—', 30)} |`)
        }
        if (gaps.length > 15) lines.push('', `其余 ${gaps.length - 15} 个见 JSON 结果 localSurface.gaps。`)
        lines.push('')
      }
    }
  }
  lines.push('## 与上次巡检对比', '')
  if (result.diff?.baseline) {
    lines.push('首次巡检，已建立基线快照，无历史结果可对比。', '')
  } else if (result.diff?.previousAt) {
    lines.push(`上次巡检时间：${result.diff.previousAt}`, '')
    if (
      result.diff.added.length === 0 &&
      result.diff.removed.length === 0 &&
      result.diff.changed.length === 0
    ) {
      lines.push(`与上次相比无变化（${result.diff.unchanged} 个开放端口）。`, '')
    } else {
      if (result.diff.added.length > 0) {
        lines.push('### 新增开放端口', '')
        lines.push('| 目标 | 地址 | 端口 | 协议 | HTTP 状态 | 服务指纹 |')
        lines.push('| --- | --- | --- | --- | --- | --- |')
        for (const item of result.diff.added) {
          lines.push(
            `| ${mdCell(item.name, 40)} | \`${item.address}\` | ${item.port} | ${item.protocol} | ${
              item.httpStatus || '—'
            } | ${mdCell(item.httpServer || item.banner || '—', 60)} |`,
          )
        }
        lines.push('')
      }
      if (result.diff.removed.length > 0) {
        lines.push('### 已关闭的端口', '')
        for (const item of result.diff.removed) {
          lines.push(
            `- ${item.name}（\`${item.address}:${item.port}\`，上次为 ${item.protocol}${
              item.httpStatus ? `，HTTP ${item.httpStatus}` : ''
            }）`,
          )
        }
        lines.push('')
      }
      if (result.diff.changed.length > 0) {
        lines.push('### 指纹或状态变化', '')
        for (const item of result.diff.changed) {
          lines.push(`- ${item.name}（\`${item.address}:${item.port}\`）：${mdCell(item.changes.join('；'), 200)}`)
        }
        lines.push('')
      }
      lines.push(`其余 ${result.diff.unchanged} 个开放端口无变化。`, '')
    }
  } else {
    lines.push('未启用历史快照，本次未做对比。', '')
  }
  if (Array.isArray(trend) && trend.length > 0) {
    const recent = trend.slice(-12)
    lines.push('## 巡检趋势', '')
    lines.push('| 巡检时间 | 开放端口 | 新增/关闭/变化 | 紧急/高/中/低 | EOL 问题 | 范围缺口 |')
    lines.push('| --- | --- | --- | --- | --- | --- |')
    for (const point of recent) {
      const s = point.summary || {}
      const r = s.risks || {}
      lines.push(
        `| ${mdCell(formatLocalTime(point.finishedAt), 24)} | ${s.openPorts ?? 0} | ${s.added ?? 0} / ${s.removed ?? 0} / ${
          s.changed ?? 0
        } | ${r.critical ?? 0} / ${r.high ?? 0} / ${r.medium ?? 0} / ${r.low ?? 0} | ${s.eolIssues ?? 0} | ${
          s.scopeGaps ?? 0
        } |`,
      )
    }
    lines.push('')
    lines.push(`> 最近 ${recent.length} 次巡检趋势（共 ${trend.length} 次快照，最多保留 30 次）。完整趋势图与端口生命周期可用 \`asset_dashboard\` 工具或 \`vuln-hunter dashboard\` 生成。`)
    lines.push('')
  }
  lines.push('## 配置与暴露面风险', '')
  const risks = Array.isArray(result.risks) ? result.risks : []
  if (risks.length === 0) {
    lines.push('未发现明显的配置与暴露面风险。', '')
  } else {
    lines.push('| 级别 | 目标 | 地址:端口 | 类别 | 标题 | 说明与建议 |')
    lines.push('| --- | --- | --- | --- | --- | --- |')
    for (const risk of risks) {
      lines.push(
        `| ${RISK_LEVEL_LABEL[risk.level] ?? risk.level} | ${mdCell(risk.name, 40)} | \`${risk.address}:${risk.port}\` | ${
          RISK_CATEGORY_LABEL[risk.category] ?? risk.category
        } | ${mdCell(risk.title, 80)} | ${mdCell(risk.detail, 220)} |`,
      )
    }
    lines.push('')
  }
  lines.push('## 生命周期（EOL）核对', '')
  const eolList = Array.isArray(result.eolChecks) ? result.eolChecks : []
  if (eolList.length === 0) {
    lines.push('未识别到可核对生命周期的产品指纹。', '')
  } else {
    lines.push('| 目标 | 地址:端口 | 产品 | 版本 | 周期 | 状态 | EOL 日期 | 扩展支持 | 周期最新版本 | 说明 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const check of eolList) {
      const note = check.error
        ? `查询失败：${check.error}`
        : check.status === 'unknown'
          ? '未匹配到 endoflife.date 版本周期'
          : check.status === 'eol' && check.extendedSupport
            ? `常规支持已结束；扩展支持至 ${check.extendedSupport}`
            : check.outdated && check.latest
              ? `低于周期最新版 ${check.latest}${check.latestReleaseDate ? `（${check.latestReleaseDate}）` : ''}`
              : '—'
      lines.push(
        `| ${check.os ? '本机操作系统' : mdCell(check.name, 40)} | ${check.os ? 'local' : `\`${check.address}:${check.port}\``} | ${mdCell(check.product, 40)} | ${
          check.version
        } | ${check.cycle || '—'} | ${mdCell(eolStatusLabel(check.status), 30)} | ${check.eolDate || '—'} | ${
          check.extendedSupport || '—'
        } | ${check.latest || '—'} | ${mdCell(note, 120)} |`,
      )
    }
    lines.push('')
  }
  const eolUnsupported = Array.isArray(result.eolUnsupported) ? result.eolUnsupported : []
  if (eolUnsupported.length > 0) {
    lines.push('未纳入 EOL 核对的产品：', '')
    for (const item of eolUnsupported) lines.push(`- ${mdCell(item, 180)}`)
    lines.push('')
  }
  const eolUnknown = Array.isArray(result.eolUnknown) ? result.eolUnknown : []
  if (eolUnknown.length > 0) {
    lines.push('未判定 EOL 的产品（版本拿不到或未匹配到周期，不代表安全）：', '')
    for (const item of eolUnknown) lines.push(`- ${mdCell(item, 180)}`)
    lines.push('')
  }
  lines.push('## 服务指纹 OSV 核对', '')
  lines.push(
    '> 指纹来源按优先级：本机二进制版本（localSurface）→ HTTP Server / X-Powered-By → 横幅 → 只读协议版本查询（probeVersion）→ X-Runtime / X-Generator / X-AspNet / 证书文本；命中的来源记在 `attributionSource`。未纳入核对的条目在末尾用 `[原因分类]` 标注（no-osv-ecosystem / version-not-exposed / no-intel-source / budget-exceeded / local-binary）。',
    '',
  )
  if (result.fingerprintChecks.length === 0) {
    lines.push('未识别到可映射到 OSV 生态包的服务指纹。', '')
  } else {
    lines.push('| 目标 | 地址:端口 | 识别产品 | 匹配包 | 版本 | 漏洞数 | 最高严重度 | KEV | 最高 EPSS |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const check of result.fingerprintChecks) {
      lines.push(
        `| ${mdCell(check.name, 40)} | \`${check.address}:${check.port}\` | ${mdCell(check.product, 40)} | ${
          check.ecosystem
        } \`${check.package}\` | ${check.version} | ${check.error ? '查询失败' : check.vulnCount} | ${
          check.error ? '—' : check.severity
        } | ${check.kevCount} | ${check.maxEpss || '—'} |`,
      )
    }
    lines.push('')
    for (const check of result.fingerprintChecks) {
      const where = `${check.product} ${check.version}（\`${check.address}:${check.port}\`）`
      if (check.error) {
        lines.push(`- ${where}：OSV 查询失败（${mdCell(check.error, 100)}）`)
        continue
      }
      if (check.vulnCount === 0) {
        lines.push(`- ${where}：OSV 未查到公开已知漏洞。`)
        continue
      }
      lines.push(`- ${where} 命中 ${check.vulnCount} 条（最高 ${check.severity}）：`)
      for (const vuln of check.vulns.slice(0, 10)) {
        lines.push(
          `  - ${vuln.id}：${vuln.severity}${vuln.cves.length > 0 ? `，${vuln.cves.join('/')}` : ''}${
            vuln.inKev ? '，KEV 已利用' : ''
          }${vuln.epss ? `，EPSS ${vuln.epss}` : ''}${
            vuln.fixed.length > 0 ? `，修复版本 ${vuln.fixed.join('/')}` : ''
          }；${mdCell(vuln.summary, 120)}`,
        )
      }
      if (check.vulnCount > 10) lines.push(`  - 其余 ${check.vulnCount - 10} 条见 JSON 结果`)
    }
    lines.push('')
  }
  if (result.fingerprintUnmapped.length > 0) {
    lines.push('未纳入 OSV 核对的指纹：', '')
    for (const item of result.fingerprintUnmapped) lines.push(`- ${mdCell(item, 160)}`)
    lines.push('')
  }
  if (result.skipped.length > 0) {
    lines.push('## 跳过的目标', '')
    for (const item of result.skipped) lines.push(`- ${mdCell(item, 160)}`)
    lines.push('')
  }
  if (result.warnings.length > 0) {
    lines.push('## 注意事项', '')
    for (const item of result.warnings) lines.push(`- ${mdCell(item, 160)}`)
    lines.push('')
  }
  lines.push('## 说明与边界', '')
  lines.push('- 本报告仅包含授权范围内的 TCP 连通性、TLS 证书与 HTTP HEAD 响应头等非侵入式指纹信息。')
  lines.push('- 未进行漏洞验证或利用、未发送攻击载荷、未尝试登录或绕过认证、未做目录爆破或压力测试。')
  lines.push('- 开放端口不等于存在漏洞；扫描结果仅代表扫描时间点的状态，请结合资产变更与授权范围一并归档。')
  lines.push('- 历史快照保存在授权清单同目录的 `.vuln-hunter-history/` 下，仅用于同一份授权清单的巡检对比，最多保留 30 次。')
  lines.push('- 指纹版本来自本机二进制版本、HTTP Server、X-Powered-By、X-Runtime、X-Generator、只读协议版本查询或服务横幅，可能被改写、缺失或与底层组件不一致；OSV 以开源包生态为单位，只核对映射表中的产品；命中不等于可被利用，未命中不等于安全；未纳入核对按原因分类标注，未纳入不等于安全。')
  lines.push('- 配置与暴露面风险基于本次协商到的 TLS 参数、证书信息、HTTP 响应头与横幅自动判断，属于启发式提示，可能受反向代理、自定义配置或认证网关影响，请结合人工核实。')
  lines.push('- TLS 旧协议探测：TLS 1.0/1.1 采用锁定版本 + `@SECLEVEL=0` 的只读握手逐版本三态探测（enabled / refused / not-probeable / indeterminate）；在 Node 24 / OpenSSL 3.x 默认安全级别下，仅设置 minVersion=TLSv1 并不会真正发出 TLS 1.0/1.1 握手，因此本工具显式锁定版本并放开客户端旧协议能力。TLS 1.2/1.3 仅记录正常协商结果（另一版本为 unknown）；SSLv2/SSLv3 无法由 Node/OpenSSL 3.x 发起握手，固定标注 not-probeable；not-probeable 与 indeterminate 均表示未判定，不代表已禁用或安全。')
  lines.push('- 生命周期（EOL）数据来自公开接口 endoflife.date，仅覆盖其收录的产品；本机操作系统 EOL 依赖 localSurface 采集到的系统版本（Windows 按 build/latest 反查周期，Linux 仅支持 Ubuntu/Debian）；发行版回移补丁、厂商扩展支持等情况需以实际支持策略为准，EOL 判断不等于存在可直接利用漏洞。')
  lines.push('- 本机监听面归属（localSurface）为显式开关：读取本机监听端口、进程名、服务名与文件版本（可能还包含可执行文件路径，仅在 includePaths=true 时写入报告，永不进入 Webhook 载荷）；回环（127.0.0.1）监听不计为网络暴露面，检测到清单外监听只作为覆盖风险提示，不会自动扫描清单外的端口。')
  lines.push('')
  return lines.join('\n')
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function htmlSeverityClass(severity) {
  const text = String(severity || '').toUpperCase()
  if (text === 'CRITICAL' || text === 'HIGH') return 'bad'
  if (text === 'MODERATE') return 'warn'
  if (text === 'LOW') return 'ok'
  return ''
}

function formatLocalTime(value) {
  const ms = Date.parse(String(value ?? ''))
  if (!Number.isFinite(ms)) return String(value ?? '')
  const date = new Date(ms)
  const pad = (n) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

/** 把一次授权扫描结果渲染成单文件、可离线打开的 HTML 巡检卡片（无外部资源、支持深色模式与打印）。 */
function buildAssetHtml(result, trend = []) {
  const esc = escapeHtml
  const checks = Array.isArray(result.fingerprintChecks) ? result.fingerprintChecks : []
  const unmapped = Array.isArray(result.fingerprintUnmapped) ? result.fingerprintUnmapped : []
  const diff = result.diff || {}
  const added = Array.isArray(diff.added) ? diff.added : []
  const removed = Array.isArray(diff.removed) ? diff.removed : []
  const changed = Array.isArray(diff.changed) ? diff.changed : []
  const vulnTotal = checks.reduce((sum, check) => sum + (Number(check.vulnCount) || 0), 0)
  const kevTotal = checks.reduce((sum, check) => sum + (Number(check.kevCount) || 0), 0)
  const hitChecks = checks.filter((check) => Number(check.vulnCount) > 0).length
  const openAssets = result.results.filter((item) => item.ports.length > 0)
  const risks = Array.isArray(result.risks) ? result.risks : []
  const eolChecks = Array.isArray(result.eolChecks) ? result.eolChecks : []
  const eolUnsupported = Array.isArray(result.eolUnsupported) ? result.eolUnsupported : []
  const eolUnknown = Array.isArray(result.eolUnknown) ? result.eolUnknown : []
  const highRiskCount = risks.filter((risk) => risk.level === 'high').length
  const midRiskCount = risks.filter((risk) => risk.level === 'medium').length
  const criticalRiskCount = risks.filter((risk) => risk.level === 'critical').length
  const eolIssueCount = eolChecks.filter((check) => check.status === 'eol' || check.status === 'eol-soon').length
  const scopeGaps = Array.isArray(result.scopeGaps) ? result.scopeGaps : []
  const publicTargets = result.results.filter((item) => item.isPublic === true)
  const trendPoints = Array.isArray(trend) ? trend : []

  const out = []
  out.push('<!DOCTYPE html>')
  out.push('<html lang="zh-CN">')
  out.push('<head>')
  out.push('<meta charset="utf-8">')
  out.push('<meta name="viewport" content="width=device-width, initial-scale=1">')
  out.push('<meta name="color-scheme" content="light dark">')
  out.push(`<title>授权资产巡检卡片 — ${esc(result.scope)}</title>`)
  out.push('<style>')
  out.push(
    ':root{color-scheme:light dark;--bg:#f4f5f7;--card:#ffffff;--ink:#1b1f24;--muted:#5b6470;--line:#d9dde3;--soft:#eef1f5;--ok:#177245;--ok-bg:#e5f4ea;--warn:#8a5200;--warn-bg:#fdf0d9;--bad:#b3261e;--bad-bg:#fbe6e4;--kev-ink:#ffffff;--kev-bg:#b3261e}',
  )
  out.push(
    '@media (prefers-color-scheme:dark){:root{--bg:#12151a;--card:#1a1f26;--ink:#e8ecf1;--muted:#9aa6b4;--line:#2c3540;--soft:#232b34;--ok:#65d08d;--ok-bg:#16301f;--warn:#f0b357;--warn-bg:#33270f;--bad:#ff8a80;--bad-bg:#3a1a17;--kev-ink:#1a1f26;--kev-bg:#ff8a80}}',
  )
  out.push(
    '*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.55}',
  )
  out.push('.wrap{max-width:1040px;margin:0 auto;padding:28px 20px 44px}')
  out.push('.kicker{font-size:12px;letter-spacing:.08em;color:var(--muted);margin:0}')
  out.push('h1{font-size:24px;font-weight:650;margin:6px 0 12px;line-height:1.3;word-break:break-word}')
  out.push('.sub{display:flex;flex-wrap:wrap;gap:6px 8px}')
  out.push(
    '.badge{display:inline-flex;align-items:center;gap:4px;padding:2px 9px;border-radius:999px;border:1px solid var(--line);background:var(--card);font-size:12px;color:var(--ink);white-space:nowrap;font-weight:400}',
  )
  out.push('.badge.ok{color:var(--ok);background:var(--ok-bg);border-color:transparent}')
  out.push('.badge.warn{color:var(--warn);background:var(--warn-bg);border-color:transparent}')
  out.push('.badge.bad{color:var(--bad);background:var(--bad-bg);border-color:transparent}')
  out.push('.badge.kev{color:var(--kev-ink);background:var(--kev-bg);border-color:transparent;font-weight:600}')
  out.push('.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:18px 0 8px}')
  out.push('.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}')
  out.push('.stat .num{font-size:26px;font-weight:650;line-height:1.2}')
  out.push('.stat .num.ok{color:var(--ok)}.stat .num.warn{color:var(--warn)}.stat .num.bad{color:var(--bad)}')
  out.push('.stat .label{font-size:12px;color:var(--muted);margin-top:2px}')
  out.push('h2{font-size:16px;font-weight:650;margin:28px 0 10px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}')
  out.push('h2 .count{font-size:12px;font-weight:400;color:var(--muted)}')
  out.push('.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:12px;break-inside:avoid}')
  out.push('.asset-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;margin-bottom:8px}')
  out.push('.asset-name{font-size:15px;font-weight:600}')
  out.push('.mono{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:12.5px}')
  out.push('.addr{color:var(--muted)}')
  out.push('.port{border-top:1px dashed var(--line);padding:11px 0 4px}')
  out.push('.asset-head+.port{border-top:0;padding-top:4px}')
  out.push('.port-line{display:flex;flex-wrap:wrap;gap:6px;align-items:center}')
  out.push('.port-no{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-weight:650;font-size:14px}')
  out.push('.port-meta{margin-top:5px;color:var(--muted);font-size:12.5px;display:flex;flex-wrap:wrap;gap:4px 16px}')
  out.push('.port-meta b{font-weight:500;color:var(--ink);word-break:break-all}')
  out.push('.empty{color:var(--muted);font-size:13px;margin:4px 0}')
  out.push('.diff-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px;font-size:13px}')
  out.push('.diff-list li{padding:8px 10px;border-radius:10px;background:var(--soft);word-break:break-word}')
  out.push('.diff-list li.added{border-left:3px solid var(--bad)}.diff-list li.removed{border-left:3px solid var(--ok)}.diff-list li.changed{border-left:3px solid var(--warn)}')
  out.push('.diff-list b{font-weight:600}')
  out.push('.fp-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px}')
  out.push('.fp-title{font-weight:600;font-size:14.5px}')
  out.push('table.vulns{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:10px}')
  out.push('table.vulns th{text-align:left;color:var(--muted);font-weight:500;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}')
  out.push('table.vulns td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}')
  out.push('table.vulns tr:last-child td{border-bottom:0}')
  out.push('.summary{color:var(--muted)}')
  out.push('.chips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 0;padding:0;list-style:none}')
  out.push('.chips li{background:var(--soft);border-radius:8px;padding:4px 9px;font-size:12px;color:var(--muted);word-break:break-word}')
  out.push('.more{font-size:12px;color:var(--muted);margin:8px 0 0}')
  out.push('.risk-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}')
  out.push('.risk-list li{padding:9px 11px;border-radius:10px;background:var(--soft);border-left:3px solid var(--line);word-break:break-word}')
  out.push('.risk-list li.high{border-left-color:var(--bad)}.risk-list li.medium{border-left-color:var(--warn)}.risk-list li.low{border-left-color:var(--muted)}')
  out.push('.risk-list li.critical{border-left-color:var(--bad);border-left-width:4px}')
  out.push('.risk-list li.critical .fp-title{font-weight:700}')
  out.push('.gap-banner{background:var(--bad-bg);border:1px solid var(--bad);border-radius:12px;padding:12px 15px;margin:14px 0 6px}')
  out.push('.gap-banner .gap-title{color:var(--bad);font-weight:650;margin-bottom:4px}')
  out.push('.gap-banner ul{margin:6px 0 0;padding-left:18px;font-size:12.5px;word-break:break-word}')
  out.push('.gap-banner li{margin:4px 0}')
  out.push('.trend-svg{width:100%;height:auto;display:block;margin-top:4px}')
  out.push('.trend-legend{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:12px;color:var(--muted);margin-top:6px}')
  out.push('.trend-legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}')
  out.push('.risk-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px;margin-bottom:2px}')
  out.push('.risk-head .fp-title{font-size:13.5px}')
  out.push('.risk-detail{color:var(--muted);font-size:12.5px}')
  out.push('footer{margin-top:30px;border-top:1px solid var(--line);padding-top:14px;color:var(--muted);font-size:12px}')
  out.push('footer ul{margin:6px 0 0;padding-left:18px}footer li{margin:3px 0}')
  out.push('@media print{body{background:#fff}.card,.stat{break-inside:avoid}.wrap{max-width:none;padding:0}}')
  out.push('</style>')
  out.push('</head>')
  out.push('<body>')
  out.push('<div class="wrap">')

  out.push('<header>')
  out.push('<p class="kicker">授权资产巡检卡片 · dsh-plugin-vuln-hunter</p>')
  out.push(`<h1>${esc(result.scope)}</h1>`)
  out.push('<div class="sub">')
  out.push(`<span class="badge">授权编号 ${esc(result.authorizationRef)}</span>`)
  out.push(`<span class="badge">授权人 ${esc(result.authorizedBy)}</span>`)
  out.push(`<span class="badge">有效期 ${esc(result.validFrom)} ~ ${esc(result.validUntil)}</span>`)
  out.push(`<span class="badge">扫描 ${esc(formatLocalTime(result.startedAt))} ~ ${esc(formatLocalTime(result.finishedAt))}</span>`)
  if (publicTargets.length > 0) out.push(`<span class="badge bad">含公网目标 ${publicTargets.length} 个</span>`)
  if (scopeGaps.length > 0) out.push(`<span class="badge kev">范围缺口 ${scopeGaps.length} 个未扫描</span>`)
  out.push('</div>')
  out.push('</header>')

  if (scopeGaps.length > 0) {
    out.push('<div class="gap-banner">')
    out.push(`<div class="gap-title">范围缺口：${scopeGaps.length} 个公网地址目标未授权、未扫描</div>`)
    out.push('<div>以下目标登记在授权范围内，但因公网地址未获授权而被跳过。若它们实际对公网开放，其上的开放端口（尤其是 VNC/RDP、数据库、缓存、Docker API 等服务）应视为紧急暴露。请确认授权后在该资产设置 <span class="mono">"allowPublic": true</span>（或清单级 <span class="mono">"allowPublicTargets": true</span>）并重新扫描。</div>')
    out.push('<ul>')
    for (const gap of scopeGaps) {
      out.push(
        `<li><b>${esc(gap.name)}</b> · <span class="mono">${esc(gap.target)} → ${esc(gap.address)}</span> · ${esc(publicReasonLabel(gap.reason))}</li>`,
      )
    }
    out.push('</ul>')
    out.push('</div>')
  }

  const statCards = [
    ['扫描目标', String(result.plannedHosts), ''],
    ['实际连接', `${result.executedChecks} / ${result.plannedChecks}`, ''],
    ['开放端口', String(result.openPorts), result.openPorts > 0 ? 'ok' : ''],
    ['新增端口', String(added.length), added.length > 0 ? 'bad' : ''],
    ['关闭端口', String(removed.length), ''],
    ['指纹或状态变化', String(changed.length), changed.length > 0 ? 'warn' : ''],
    ['指纹命中漏洞', String(vulnTotal), vulnTotal > 0 ? 'bad' : ''],
    ['KEV 已利用', String(kevTotal), kevTotal > 0 ? 'bad' : ''],
    [
      '暴露面风险（紧急/高/中）',
      `${criticalRiskCount} / ${highRiskCount} / ${midRiskCount}`,
      criticalRiskCount > 0 || highRiskCount > 0 ? 'bad' : midRiskCount > 0 ? 'warn' : '',
    ],
    [
      'EOL 风险',
      String(eolIssueCount),
      eolChecks.some((check) => check.status === 'eol') ? 'bad' : eolIssueCount > 0 ? 'warn' : '',
    ],
    ['范围缺口（未扫描）', String(scopeGaps.length), scopeGaps.length > 0 ? 'bad' : ''],
  ]
  out.push('<section class="stats">')
  for (const [label, num, cls] of statCards) {
    out.push(`<div class="stat"><div class="num ${cls}">${esc(num)}</div><div class="label">${esc(label)}</div></div>`)
  }
  out.push('</section>')

  if (result.localSurface?.requested) {
    const ls = result.localSurface
    out.push(`<h2>本机监听面归属 <span class="count">${ls.available ? `${esc(ls.totals.listeners)} 个去重监听端口` : '未采集'}</span></h2>`)
    out.push('<div class="card">')
    if (!ls.available) {
      out.push(`<p class="empty">未采集本机监听面：${esc(ls.reason || '采集失败')}</p>`)
    } else {
      out.push(
        `<p class="empty">来源：${ls.source === 'file' ? '本地导出文件' : '本机实时采集'}；全网卡 ${esc(ls.totals.all)} / 指定地址 ${esc(ls.totals.specific)} / 回环 ${esc(ls.totals.loopback)}（共 ${esc(ls.totals.listeners)} 个去重监听端口）。</p>`,
      )
      const gaps = Array.isArray(ls.gaps) ? ls.gaps : []
      if (gaps.length === 0) {
        out.push('<p class="empty">非回环监听端口均已包含在授权清单内。</p>')
      } else {
        out.push('<ul class="chips">')
        for (const gap of gaps.slice(0, 15)) {
          out.push(
            `<li>:${esc(gap.port)} · ${esc(gap.bind)} · ${esc(gap.processName || '未知进程')}${gap.service ? ` · ${esc(gap.service)}` : ''}</li>`,
          )
        }
        out.push('</ul>')
        if (gaps.length > 15) out.push(`<p class="more">其余 ${esc(gaps.length - 15)} 个未纳入清单的监听端口见 JSON 结果。</p>`)
      }
    }
    out.push('</div>')
  }

  out.push(`<h2>资产与服务指纹 <span class="count">${result.results.length} 个目标，${openAssets.length} 个有开放端口</span></h2>`)
  if (openAssets.length === 0) {
    out.push('<div class="card"><p class="empty">未发现开放端口。</p></div>')
  }
  for (const item of result.results) {
    out.push('<article class="card">')
    out.push('<div class="asset-head">')
    out.push(`<span class="asset-name">${esc(item.name)}</span>`)
    out.push(`<span class="mono addr">${esc(item.address)}${item.target && item.target !== item.address ? `（${esc(item.target)}）` : ''}</span>`)
    out.push(`<span class="badge">检查 ${esc(item.checkedPorts)} 个端口</span>`)
    out.push(`<span class="badge ${item.ports.length > 0 ? 'ok' : ''}">开放 ${item.ports.length}</span>`)
    if (item.isPublic === true) out.push('<span class="badge kev">公网地址</span>')
    out.push('</div>')
    if (item.ports.length === 0) {
      out.push('<p class="empty">该目标未发现开放端口。</p>')
    }
    for (const port of item.ports) {
      const certClass = port.tlsValidTo ? (port.tlsDaysLeft <= 0 ? 'bad' : port.tlsDaysLeft <= 30 ? 'warn' : 'ok') : ''
      const httpClass = port.httpStatus >= 500 ? 'bad' : port.httpStatus >= 400 ? 'warn' : port.httpStatus > 0 ? 'ok' : ''
      out.push('<div class="port">')
      out.push('<div class="port-line">')
      out.push(`<span class="port-no">:${esc(port.port)}</span>`)
      out.push(`<span class="badge">${esc(port.protocol || 'tcp')}</span>`)
      if (port.httpStatus > 0) out.push(`<span class="badge ${httpClass}">HTTP ${esc(port.httpStatus)}</span>`)
      if (port.httpServer) out.push(`<span class="badge mono">${esc(port.httpServer)}</span>`)
      if (port.tlsValidTo) out.push(`<span class="badge ${certClass}">证书剩余 ${esc(port.tlsDaysLeft)} 天</span>`)
      out.push('</div>')
      const meta = []
      const tlsSummary = [port.tlsProtocol, port.tlsCipher].filter(Boolean).join(' / ')
      if (tlsSummary) meta.push(`<span>TLS <b class="mono">${esc(tlsSummary)}</b></span>`)
      if (port.tlsSubject) meta.push(`<span>证书主题 <b>${esc(port.tlsSubject)}</b></span>`)
      if (port.tlsIssuer) meta.push(`<span>签发者 <b>${esc(port.tlsIssuer)}</b></span>`)
      if (port.tlsValidTo) meta.push(`<span>到期 <b>${esc(port.tlsValidTo)}</b></span>`)
      const missingHeaders = Array.isArray(port.missingSecurityHeaders) ? port.missingSecurityHeaders : []
      if (missingHeaders.length > 0) meta.push(`<span>缺失安全响应头 <b>${esc(missingHeaders.join('、'))}</b></span>`)
      if (port.banner) meta.push(`<span>横幅 <b class="mono">${esc(port.banner)}</b></span>`)
      if (port.bind || port.processName) {
        meta.push(
          `<span>本机归属 <b>${esc([port.bind, port.processName ? `进程 ${port.processName}` : '', port.service ? `服务 ${port.service}` : '', port.exePath ? `路径 ${port.exePath}` : '', port.fileVersion ? `版本 ${port.fileVersion}` : ''].filter(Boolean).join(' / '))}</b></span>`,
        )
      }
      if (port.tlsOnly === 'legacy') meta.push('<span>仅旧 TLS 协议可握手</span>')
      if (port.tlsProbe) {
        const tp = port.tlsProbe
        meta.push(
          `<span>TLS 版本探测 <b class="mono">1.0 ${esc(tp.tls10)} / 1.1 ${esc(tp.tls11)} / 1.2 ${esc(tp.tls12)} / 1.3 ${esc(tp.tls13)} / SSLv3 ${esc(tp.ssl3)}</b></span>`,
        )
      }
      if (port.probeVersion) meta.push(`<span>只读版本查询 <b class="mono">${esc(port.probeVersion)}</b></span>`)
      if (meta.length > 0) out.push(`<div class="port-meta">${meta.join('')}</div>`)
      out.push('</div>')
    }
    out.push('</article>')
  }

  out.push('<h2>与上次巡检对比</h2>')
  out.push('<div class="card">')
  if (diff.baseline) {
    out.push('<p class="empty">首次巡检，已建立基线快照，暂无历史结果可对比。</p>')
  } else if (diff.previousAt) {
    out.push(`<p class="empty">上次巡检时间：${esc(formatLocalTime(diff.previousAt))}（${esc(diff.previousAt)}）</p>`)
    if (added.length === 0 && removed.length === 0 && changed.length === 0) {
      out.push(`<p class="empty">与上次相比无变化，${esc(diff.unchanged)} 个开放端口状态未变。</p>`)
    } else {
      out.push('<ul class="diff-list">')
      for (const item of added) {
        out.push(
          `<li class="added"><b>新增开放</b> ${esc(item.name)}（${esc(item.address)}）:${esc(item.port)} · ${esc(item.protocol || 'tcp')} ${
            item.httpStatus ? `· HTTP ${esc(item.httpStatus)}` : ''
          }${item.httpServer || item.banner ? ` · ${esc(item.httpServer || item.banner)}` : ''}</li>`,
        )
      }
      for (const item of removed) {
        out.push(
          `<li class="removed"><b>已关闭</b> ${esc(item.name)}（${esc(item.address)}）:${esc(item.port)} · 上次为 ${esc(item.protocol || 'tcp')}${
            item.httpStatus ? `，HTTP ${esc(item.httpStatus)}` : ''
          }</li>`,
        )
      }
      for (const item of changed) {
        out.push(
          `<li class="changed"><b>指纹或状态变化</b> ${esc(item.name)}（${esc(item.address)}）:${esc(item.port)} · ${esc(item.changes.join('；'))}</li>`,
        )
      }
      out.push('</ul>')
      if (diff.unchanged > 0) out.push(`<p class="more">其余 ${esc(diff.unchanged)} 个开放端口无变化。</p>`)
    }
  } else {
    out.push('<p class="empty">未启用历史快照，本次未做对比。</p>')
  }
  out.push('</div>')

  if (trendPoints.length > 0) {
    const recent = trendPoints.slice(-12)
    out.push(`<h2>巡检趋势 <span class="count">最近 ${recent.length} 次（共 ${trendPoints.length} 次快照）</span></h2>`)
    out.push('<div class="card">')
    out.push(buildTrendMiniSvg(recent))
    out.push('<table class="vulns"><thead><tr><th>巡检时间</th><th>开放端口</th><th>新增/关闭/变化</th><th>紧急/高/中/低</th><th>EOL 问题</th><th>范围缺口</th></tr></thead><tbody>')
    for (const point of recent) {
      const s = point.summary || {}
      const r = s.risks || {}
      out.push('<tr>')
      out.push(`<td class="mono">${esc(formatLocalTime(point.finishedAt))}</td>`)
      out.push(`<td>${esc(s.openPorts ?? 0)}</td>`)
      out.push(`<td>${esc(s.added ?? 0)} / ${esc(s.removed ?? 0)} / ${esc(s.changed ?? 0)}</td>`)
      out.push(`<td>${esc(r.critical ?? 0)} / ${esc(r.high ?? 0)} / ${esc(r.medium ?? 0)} / ${esc(r.low ?? 0)}</td>`)
      out.push(`<td>${esc(s.eolIssues ?? 0)}</td>`)
      out.push(`<td>${esc(s.scopeGaps ?? 0)}</td>`)
      out.push('</tr>')
    }
    out.push('</tbody></table>')
    out.push('<p class="more">完整趋势图、风险走势与端口生命周期可用 asset_dashboard 工具或 vuln-hunter dashboard 命令生成。</p>')
    out.push('</div>')
  }

  out.push(`<h2>配置与暴露面风险 <span class="count">共 ${risks.length} 项，紧急 ${criticalRiskCount} 项、高风险 ${highRiskCount} 项、中风险 ${midRiskCount} 项</span></h2>`)
  if (risks.length === 0) {
    out.push('<div class="card"><p class="empty">未发现明显的配置与暴露面风险。</p></div>')
  } else {
    out.push('<div class="card"><ul class="risk-list">')
    for (const risk of risks) {
      const level = ['critical', 'high', 'medium', 'low', 'info'].includes(risk.level) ? risk.level : 'info'
      const badgeClass = level === 'critical' ? 'kev' : level === 'high' ? 'bad' : level === 'medium' ? 'warn' : ''
      out.push(`<li class="${level}">`)
      out.push('<div class="risk-head">')
      out.push(`<span class="badge ${badgeClass}">${esc(RISK_LEVEL_LABEL[level] || level)}</span>`)
      out.push(`<span class="badge">${esc(RISK_CATEGORY_LABEL[risk.category] || risk.category)}</span>`)
      out.push(`<span class="fp-title">${esc(risk.title)}</span>`)
      out.push(
        `<span class="mono addr">${esc(risk.name)} · ${esc(risk.address)}${risk.port ? `:${esc(risk.port)}` : ''}</span>`,
      )
      out.push('</div>')
      out.push(`<div class="risk-detail">${esc(risk.detail)}</div>`)
      out.push('</li>')
    }
    out.push('</ul></div>')
  }

  out.push(`<h2>生命周期（EOL）核对 <span class="count">${eolChecks.length} 个核对项，${eolIssueCount} 个已停止或即将停止维护</span></h2>`)
  if (eolChecks.length === 0 && eolUnsupported.length === 0) {
    out.push('<div class="card"><p class="empty">未识别到可核对生命周期的产品指纹。</p></div>')
  } else {
    out.push('<div class="card">')
    if (eolChecks.length === 0) {
      out.push('<p class="empty">未识别到可核对生命周期的产品指纹。</p>')
    } else {
      out.push('<table class="vulns"><thead><tr><th>目标</th><th>地址:端口</th><th>产品</th><th>周期</th><th>状态</th><th>EOL 日期</th><th>周期最新</th><th>说明</th></tr></thead><tbody>')
      for (const check of eolChecks) {
        const statusClass =
          check.status === 'eol' ? 'bad' : check.status === 'eol-soon' ? 'warn' : check.status === 'supported' ? 'ok' : ''
        let note = '—'
        if (check.error) note = `查询失败：${check.error}`
        else if (check.status === 'unknown') note = '未匹配到 endoflife.date 版本周期'
        else if (check.status === 'eol' && check.extendedSupport) note = `常规支持已结束；扩展支持至 ${check.extendedSupport}`
        else if (check.outdated && check.latest) note = `低于周期最新版 ${check.latest}`
        out.push('<tr>')
        out.push(`<td>${esc(check.os ? '本机操作系统' : check.name)}</td>`)
        out.push(`<td class="mono">${esc(check.os ? 'local' : `${check.address}:${check.port}`)}</td>`)
        out.push(`<td>${esc(check.product)} ${esc(check.version)}</td>`)
        out.push(`<td class="mono">${esc(check.cycle || '—')}</td>`)
        out.push(`<td><span class="badge ${statusClass}">${esc(eolStatusLabel(check.status))}</span></td>`)
        out.push(`<td class="mono">${esc(check.eolDate || '—')}</td>`)
        out.push(`<td class="mono">${esc(check.latest || '—')}</td>`)
        out.push(`<td class="summary">${esc(note)}</td>`)
        out.push('</tr>')
      }
      out.push('</tbody></table>')
    }
    if (eolUnsupported.length > 0) {
      out.push('<div class="fp-title" style="margin-top:12px">未纳入 EOL 核对的产品</div><ul class="chips">')
      for (const item of eolUnsupported) out.push(`<li>${esc(item)}</li>`)
      out.push('</ul>')
    }
    if (eolUnknown.length > 0) {
      out.push('<div class="fp-title" style="margin-top:12px">未判定 EOL 的产品（版本拿不到或未匹配到周期，不代表安全）</div><ul class="chips">')
      for (const item of eolUnknown) out.push(`<li>${esc(item)}</li>`)
      out.push('</ul>')
    }
    out.push('</div>')
  }

  out.push(`<h2>服务指纹 OSV 核对 <span class="count">${checks.length} 个映射指纹，${hitChecks} 个命中漏洞</span></h2>`)
  if (checks.length === 0) {
    out.push('<div class="card"><p class="empty">未识别到可映射到 OSV 生态包的服务指纹。</p></div>')
  }
  for (const check of checks) {
    out.push('<article class="card">')
    out.push('<div class="fp-head">')
    out.push(`<span class="fp-title">${esc(check.product)} ${esc(check.version)}</span>`)
    out.push(`<span class="mono addr">${esc(check.ecosystem)} · ${esc(check.package)}</span>`)
    out.push(`<span class="badge">${esc(check.name)} ${esc(check.address)}:${esc(check.port)}</span>`)
    if (check.error) {
      out.push('<span class="badge bad">OSV 查询失败</span>')
    } else {
      if (check.vulnCount > 0) {
        out.push(`<span class="badge ${htmlSeverityClass(check.severity)}">最高 ${esc(check.severity)}</span>`)
        out.push(`<span class="badge ${check.vulnCount > 0 ? 'bad' : ''}">漏洞 ${esc(check.vulnCount)}</span>`)
      } else {
        out.push('<span class="badge ok">未查到已知漏洞</span>')
      }
      if (check.kevCount > 0) out.push(`<span class="badge kev">KEV 已利用 ${esc(check.kevCount)}</span>`)
      if (check.maxEpss) out.push(`<span class="badge">最高 EPSS ${esc(check.maxEpss)}</span>`)
    }
    out.push('</div>')
    if (check.error) {
      out.push(`<p class="empty">OSV 查询失败：${esc(cleanText(check.error, 200))}</p>`)
    } else if (check.vulnCount === 0) {
      out.push('<p class="empty">OSV 未查到公开已知漏洞。</p>')
    } else {
      out.push('<table class="vulns"><thead><tr><th>漏洞</th><th>严重度</th><th>CVE / 别名</th><th>KEV</th><th>EPSS</th><th>修复版本</th><th>摘要</th></tr></thead><tbody>')
      for (const vuln of check.vulns.slice(0, 10)) {
        const aliases = vuln.cves.length > 0 ? vuln.cves : vuln.aliases
        out.push('<tr>')
        out.push(`<td class="mono">${esc(vuln.id)}</td>`)
        out.push(`<td><span class="badge ${htmlSeverityClass(vuln.severity)}">${esc(vuln.severity)}</span></td>`)
        out.push(`<td class="mono">${esc(aliases.slice(0, 3).join(', ') || '—')}</td>`)
        out.push(`<td>${vuln.inKev ? '<span class="badge kev">KEV 已利用</span>' : '—'}</td>`)
        out.push(`<td>${vuln.epss ? esc(vuln.epss) : '—'}</td>`)
        out.push(`<td class="mono">${esc(vuln.fixed.slice(0, 3).join(', ') || '—')}</td>`)
        out.push(`<td class="summary">${esc(cleanText(vuln.summary, 140))}</td>`)
        out.push('</tr>')
      }
      out.push('</tbody></table>')
      if (check.vulnCount > 10) out.push(`<p class="more">其余 ${esc(check.vulnCount - 10)} 条见 JSON 结果。</p>`)
    }
    out.push('</article>')
  }
  if (unmapped.length > 0) {
    out.push('<div class="card"><div class="fp-title">未纳入 OSV 核对的指纹</div><p class="more">按原因分类标注：no-osv-ecosystem / version-not-exposed / no-intel-source / budget-exceeded / local-binary；未纳入核对不等于安全。</p><ul class="chips">')
    for (const item of unmapped) out.push(`<li>${esc(item)}</li>`)
    out.push('</ul></div>')
  }
  if (result.skipped.length > 0) {
    out.push('<h2>跳过的目标</h2><div class="card"><ul class="chips">')
    for (const item of result.skipped) out.push(`<li>${esc(item)}</li>`)
    out.push('</ul></div>')
  }
  if (result.warnings.length > 0) {
    out.push('<h2>注意事项</h2><div class="card"><ul class="chips">')
    for (const item of result.warnings) out.push(`<li>${esc(item)}</li>`)
    out.push('</ul></div>')
  }

  out.push('<footer>')
  out.push(`<div>生成时间 ${esc(formatLocalTime(new Date().toISOString()))} · 授权编号 ${esc(result.authorizationRef)}</div>`)
  out.push('<ul>')
  out.push('<li>本卡片仅包含授权范围内的 TCP 连通性、TLS 证书与 HTTP HEAD 响应头等非侵入式指纹信息。</li>')
  out.push('<li>未进行漏洞验证或利用、未发送攻击载荷、未尝试登录或绕过认证、未做目录爆破或压力测试。</li>')
  out.push('<li>开放端口不等于存在漏洞；结果仅代表扫描时间点的状态，请结合资产变更与授权范围一并归档。</li>')
  out.push('<li>指纹版本来自本机二进制版本、HTTP Server、X-Powered-By、X-Runtime、X-Generator、只读协议版本查询或服务横幅，可能被改写、缺失或与底层组件不一致；OSV 以开源包生态为单位，只核对映射表中的产品；命中不等于可被利用，未命中不等于安全；未纳入核对按原因分类标注，未纳入不等于安全。</li>')
  out.push('<li>TLS 旧协议探测采用锁定版本 + @SECLEVEL=0 的只读握手逐版本三态判断（enabled / refused / not-probeable / indeterminate）；SSLv2/SSLv3 无法由 Node/OpenSSL 3.x 发起握手，固定标注 not-probeable；not-probeable 与 indeterminate 均表示未判定，不代表已禁用或安全。</li>')
  out.push('<li>本机监听面归属为显式开关（allowLocalSurface / localSurface）：读取本机监听端口与进程信息，可执行文件路径 exePath 仅在 includePaths=true 时写入报告且永不进入 Webhook；回环监听不计为网络暴露面，清单外监听只作覆盖提示，不会自动扫描。</li>')
  out.push('<li>配置与暴露面风险基于本次协商到的 TLS 参数、证书信息、HTTP 响应头与横幅自动判断，属于启发式提示，可能受反向代理、自定义配置或认证网关影响，请结合人工核实。</li>')
  out.push('<li>生命周期（EOL）数据来自公开接口 endoflife.date，仅覆盖其收录的产品；发行版回移补丁、厂商扩展支持等情况需以实际支持策略为准，EOL 判断不等于存在可直接利用漏洞。</li>')
  out.push('<li>公网目标（授权清单中 allowPublic / allowPublicTargets 放行）上的暴露服务与旧 TLS 协议等风险会按暴露面上调等级（最高为紧急）；公网未授权的目标不会扫描，而是列为“范围缺口”并在风险列表与看板中持续提示。</li>')
  out.push('<li>历史快照保存在授权清单同目录的 .vuln-hunter-history/ 下，仅用于同一份授权清单的巡检对比，最多保留 30 次。</li>')
  out.push('</ul>')
  out.push('</footer>')
  out.push('</div>')
  out.push('</body>')
  out.push('</html>')
  out.push('')
  return out.join('\n')
}

// ---------- 快照摘要、趋势图与资产趋势看板 ----------

function emptyRiskCounts() {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
}

function countRiskLevels(risks) {
  const counts = emptyRiskCounts()
  for (const risk of Array.isArray(risks) ? risks : []) {
    if (risk && Object.prototype.hasOwnProperty.call(counts, risk.level)) counts[risk.level] += 1
  }
  return counts
}

/** 把历史快照统一成 { finishedAt, summary } 趋势点；兼容 v0.12 及更早没有 summary 的快照。 */
function normalizeSnapshotSummary(snapshot) {
  const raw = snapshot?.summary
  if (raw && typeof raw === 'object') {
    const risks = raw.risks || {}
    return {
      finishedAt: String(snapshot?.finishedAt ?? ''),
      summary: {
        openPorts: Number(raw.openPorts) || 0,
        publicTargets: Number(raw.publicTargets) || 0,
        risks: {
          critical: Number(risks.critical) || 0,
          high: Number(risks.high) || 0,
          medium: Number(risks.medium) || 0,
          low: Number(risks.low) || 0,
          info: Number(risks.info) || 0,
        },
        eolIssues: Number(raw.eolIssues) || 0,
        scopeGaps: Number(raw.scopeGaps) || 0,
        added: Number(raw.added) || 0,
        removed: Number(raw.removed) || 0,
        changed: Number(raw.changed) || 0,
        targets: Number(raw.targets) || 0,
        executedChecks: Number(raw.executedChecks) || 0,
        partial: raw.partial === true,
      },
    }
  }
  const results = Array.isArray(snapshot?.results) ? snapshot.results : []
  let openPorts = 0
  let publicTargets = 0
  for (const item of results) {
    openPorts += Array.isArray(item?.ports) ? item.ports.length : 0
    if (item?.isPublic === true) publicTargets += 1
  }
  return {
    finishedAt: String(snapshot?.finishedAt ?? ''),
    summary: {
      openPorts,
      publicTargets,
      risks: emptyRiskCounts(),
      eolIssues: 0,
      scopeGaps: 0,
      added: 0,
      removed: 0,
      changed: 0,
      targets: results.length,
      executedChecks: 0,
      partial: true,
    },
  }
}

function buildSnapshotSummary({ openPorts, results, risks, eolChecks, scopeGaps, diff, executedChecks }) {
  return {
    openPorts,
    publicTargets: results.filter((item) => item.isPublic === true).length,
    risks: countRiskLevels(risks),
    eolIssues: eolChecks.filter((check) => check.status === 'eol' || check.status === 'eol-soon').length,
    scopeGaps: scopeGaps.length,
    added: diff?.added?.length ?? 0,
    removed: diff?.removed?.length ?? 0,
    changed: diff?.changed?.length ?? 0,
    targets: results.length,
    executedChecks,
    partial: false,
  }
}

function shortTimeLabel(value) {
  const full = formatLocalTime(value)
  return full.length >= 16 ? full.slice(5, 16) : full
}

function svgLineChart(points, { getValue, getLabel, color = 'var(--c-open)', height = 180, width = 960, unit = '' }) {
  const n = points.length
  if (n === 0) return ''
  const padL = 42
  const padR = 18
  const padT = 14
  const padB = 28
  const plotW = width - padL - padR
  const plotH = height - padT - padB
  const values = points.map((p) => Number(getValue(p)) || 0)
  const yMax = Math.max(4, Math.ceil(Math.max(...values) / 4) * 4)
  const x = (i) => (n === 1 ? padL + plotW / 2 : padL + (plotW * i) / (n - 1))
  const y = (v) => padT + plotH * (1 - v / yMax)
  const parts = []
  parts.push(`<svg class="trend-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="趋势图">`)
  for (let t = 0; t <= 4; t += 1) {
    const value = (yMax * t) / 4
    const gy = y(value)
    parts.push(
      `<line x1="${padL}" y1="${gy.toFixed(1)}" x2="${width - padR}" y2="${gy.toFixed(1)}" stroke="var(--c-grid)" stroke-width="1"${t === 0 ? '' : ' stroke-dasharray="3 4"'}/>`,
    )
    parts.push(
      `<text x="${padL - 8}" y="${(gy + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="var(--c-muted)">${escapeHtml(
        Number.isInteger(value) ? String(value) : value.toFixed(1),
      )}</text>`,
    )
  }
  const coords = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`)
  const area = `M ${x(0).toFixed(1)} ${y(values[0]).toFixed(1)} ${values
    .map((v, i) => `L ${x(i).toFixed(1)} ${y(v).toFixed(1)}`)
    .join(' ')} L ${x(n - 1).toFixed(1)} ${y(0).toFixed(1)} L ${x(0).toFixed(1)} ${y(0).toFixed(1)} Z`
  parts.push(`<path d="${area}" fill="${color}" fill-opacity="0.13" stroke="none"/>`)
  parts.push(`<polyline points="${coords.join(' ')}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`)
  for (let i = 0; i < n; i += 1) {
    parts.push(
      `<circle cx="${x(i).toFixed(1)}" cy="${y(values[i]).toFixed(1)}" r="3.2" fill="${color}"><title>${escapeHtml(
        getLabel(points[i]),
      )}：${values[i]}${escapeHtml(unit)}</title></circle>`,
    )
  }
  const maxLabels = 7
  const step = Math.max(1, Math.ceil(n / maxLabels))
  for (let i = 0; i < n; i += step) {
    parts.push(
      `<text x="${x(i).toFixed(1)}" y="${height - 8}" text-anchor="middle" font-size="10.5" fill="var(--c-muted)">${escapeHtml(
        shortTimeLabel(points[i].finishedAt),
      )}</text>`,
    )
  }
  if (n > 1 && (n - 1) % step !== 0) {
    parts.push(
      `<text x="${x(n - 1).toFixed(1)}" y="${height - 8}" text-anchor="end" font-size="10.5" fill="var(--c-muted)">${escapeHtml(
        shortTimeLabel(points[n - 1].finishedAt),
      )}</text>`,
    )
  }
  parts.push('</svg>')
  return parts.join('')
}

function svgStackedBars(points, series, { height = 190, width = 960 } = {}) {
  const n = points.length
  if (n === 0) return ''
  const padL = 42
  const padR = 18
  const padT = 14
  const padB = 28
  const plotW = width - padL - padR
  const plotH = height - padT - padB
  const totals = points.map((p) => series.reduce((sum, s) => sum + (Number(s.getValue(p)) || 0), 0))
  const yMax = Math.max(4, Math.ceil(Math.max(...totals) / 4) * 4)
  const slot = plotW / n
  const barW = Math.max(4, Math.min(44, slot * 0.62))
  const yBottom = padT + plotH
  const y = (v) => yBottom - (plotH * v) / yMax
  const parts = []
  parts.push(`<svg class="trend-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="风险等级趋势图">`)
  for (let t = 0; t <= 4; t += 1) {
    const value = (yMax * t) / 4
    const gy = y(value)
    parts.push(
      `<line x1="${padL}" y1="${gy.toFixed(1)}" x2="${width - padR}" y2="${gy.toFixed(1)}" stroke="var(--c-grid)" stroke-width="1"${t === 0 ? '' : ' stroke-dasharray="3 4"'}/>`,
    )
    parts.push(
      `<text x="${padL - 8}" y="${(gy + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="var(--c-muted)">${escapeHtml(
        Number.isInteger(value) ? String(value) : value.toFixed(1),
      )}</text>`,
    )
  }
  for (let i = 0; i < n; i += 1) {
    const x0 = padL + slot * i + (slot - barW) / 2
    let acc = 0
    for (const s of series) {
      const v = Number(s.getValue(points[i])) || 0
      if (v <= 0) continue
      const h = (plotH * v) / yMax
      const ry = yBottom - acc - h
      parts.push(
        `<rect x="${x0.toFixed(1)}" y="${ry.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1, h).toFixed(1)}" fill="${s.color}"><title>${escapeHtml(
          shortTimeLabel(points[i].finishedAt),
        )} ${escapeHtml(s.label)}：${v} 项</title></rect>`,
      )
      acc += h
    }
  }
  const maxLabels = 7
  const step = Math.max(1, Math.ceil(n / maxLabels))
  for (let i = 0; i < n; i += step) {
    const cx = padL + slot * i + slot / 2
    parts.push(
      `<text x="${cx.toFixed(1)}" y="${height - 8}" text-anchor="middle" font-size="10.5" fill="var(--c-muted)">${escapeHtml(
        shortTimeLabel(points[i].finishedAt),
      )}</text>`,
    )
  }
  parts.push('</svg>')
  return parts.join('')
}

function buildTrendMiniSvg(points) {
  if (!Array.isArray(points) || points.length === 0) return ''
  const n = points.length
  if (n === 1) {
    return '<p class="empty">目前只有 1 次快照，后续巡检会自动在此显示趋势。</p>'
  }
  return svgLineChart(points, {
    getValue: (p) => p.summary.openPorts,
    getLabel: (p) => formatLocalTime(p.finishedAt),
    color: 'var(--c-open)',
    height: 150,
    unit: ' 个',
  })
}

function assetDashboardFile(scopePath) {
  const base =
    basename(scopePath)
      .replace(/\.[^.]+$/, '')
      .replace(/[^A-Za-z0-9._-]+/g, '_')
      .slice(0, 60) || 'scope'
  return join(dirname(scopePath), `${base}-dashboard.html`)
}

function buildPortLifecycle(snapshots) {
  const map = new Map()
  const latestIndex = snapshots.length - 1
  snapshots.forEach((snap, index) => {
    const at = String(snap?.finishedAt ?? '')
    for (const item of Array.isArray(snap?.results) ? snap.results : []) {
      for (const port of Array.isArray(item?.ports) ? item.ports : []) {
        const key = `${item.address}|${port.port}`
        let row = map.get(key)
        if (!row) {
          row = {
            name: String(item.name ?? ''),
            target: String(item.target ?? ''),
            address: String(item.address ?? ''),
            port: Number(port.port),
            protocol: '',
            httpServer: '',
            banner: '',
            firstSeen: at,
            lastSeen: at,
            seenCount: 0,
            lastIndex: -1,
            prints: new Set(),
          }
          map.set(key, row)
        }
        row.name = String(item.name ?? row.name)
        row.target = String(item.target ?? row.target)
        row.protocol = String(port.protocol ?? '')
        row.httpServer = String(port.httpServer ?? '')
        row.banner = String(port.banner ?? '')
        row.lastSeen = at
        row.seenCount += 1
        row.lastIndex = index
        row.prints.add(`${port.protocol ?? ''}|${port.httpServer ?? ''}|${port.banner ?? ''}|${port.tlsSubject ?? ''}`)
      }
    }
  })
  return [...map.values()]
    .map(({ prints, lastIndex, ...row }) => ({
      ...row,
      status: lastIndex === latestIndex ? (row.seenCount > 1 ? '持续开放' : '最近新增') : '最近关闭',
      fingerprintChanges: Math.max(0, prints.size - 1),
    }))
    .sort(
      (a, b) =>
        (a.status === '最近关闭' ? 1 : 0) - (b.status === '最近关闭' ? 1 : 0) ||
        String(b.lastSeen).localeCompare(String(a.lastSeen)) ||
        a.address.localeCompare(b.address) ||
        a.port - b.port,
    )
}

/** 生成单文件离线资产巡检趋势看板（内联 SVG 图表、深色模式、打印友好、无外部资源）。 */
function buildAssetDashboard(meta, snapshots) {
  const esc = escapeHtml
  const points = snapshots.map(normalizeSnapshotSummary)
  const latestPoint = points[points.length - 1]
  const latestSummary = latestPoint.summary
  const latestRaw = snapshots[snapshots.length - 1]
  const previousRaw = snapshots.length > 1 ? snapshots[snapshots.length - 2] : null
  const latestDiff = previousRaw
    ? diffAssetSnapshots(previousRaw, latestRaw.results)
    : { baseline: true, previousAt: '', added: [], removed: [], changed: [], unchanged: 0 }
  const lifecycle = buildPortLifecycle(snapshots)
  const riskCounts = latestSummary.risks
  const latestGaps = Array.isArray(latestRaw?.scopeGaps) ? latestRaw.scopeGaps : []
  const riskSeries = [
    { key: 'critical', label: '紧急', color: 'var(--c-critical)', getValue: (p) => p.summary.risks.critical },
    { key: 'high', label: '高', color: 'var(--c-high)', getValue: (p) => p.summary.risks.high },
    { key: 'medium', label: '中', color: 'var(--c-medium)', getValue: (p) => p.summary.risks.medium },
    { key: 'low', label: '低', color: 'var(--c-low)', getValue: (p) => p.summary.risks.low },
  ]
  const partialCount = points.filter((p) => p.summary.partial).length

  const out = []
  out.push('<!DOCTYPE html>')
  out.push('<html lang="zh-CN">')
  out.push('<head>')
  out.push('<meta charset="utf-8">')
  out.push('<meta name="viewport" content="width=device-width, initial-scale=1">')
  out.push('<meta name="color-scheme" content="light dark">')
  out.push(`<title>资产巡检趋势看板 — ${esc(meta.scope)}</title>`)
  out.push('<style>')
  out.push(
    ':root{color-scheme:light dark;--bg:#f4f5f7;--card:#ffffff;--ink:#1b1f24;--muted:#5b6470;--line:#d9dde3;--soft:#eef1f5;--ok:#177245;--ok-bg:#e5f4ea;--warn:#8a5200;--warn-bg:#fdf0d9;--bad:#b3261e;--bad-bg:#fbe6e4;--c-open:#2563eb;--c-critical:#b3261e;--c-high:#d97706;--c-medium:#ca8a04;--c-low:#64748b;--c-grid:#d9dde3}',
  )
  out.push(
    '@media (prefers-color-scheme:dark){:root{--bg:#12151a;--card:#1a1f26;--ink:#e8ecf1;--muted:#9aa6b4;--line:#2c3540;--soft:#232b34;--ok:#65d08d;--ok-bg:#16301f;--warn:#f0b357;--warn-bg:#33270f;--bad:#ff8a80;--bad-bg:#3a1a17;--c-open:#7cb7ff;--c-critical:#ff8a80;--c-high:#f0b357;--c-medium:#f0d264;--c-low:#9aa6b4;--c-grid:#2c3540}}',
  )
  out.push('*{box-sizing:border-box}')
  out.push('body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.55}')
  out.push('.wrap{max-width:1120px;margin:0 auto;padding:28px 20px 44px}')
  out.push('.kicker{font-size:12px;letter-spacing:.08em;color:var(--muted);margin:0}')
  out.push('h1{font-size:24px;font-weight:650;margin:6px 0 12px;line-height:1.3;word-break:break-word}')
  out.push('.sub{display:flex;flex-wrap:wrap;gap:6px 8px}')
  out.push('.badge{display:inline-flex;align-items:center;gap:4px;padding:2px 9px;border-radius:999px;border:1px solid var(--line);background:var(--card);font-size:12px;color:var(--ink);white-space:nowrap}')
  out.push('.badge.ok{color:var(--ok);background:var(--ok-bg);border-color:transparent}')
  out.push('.badge.warn{color:var(--warn);background:var(--warn-bg);border-color:transparent}')
  out.push('.badge.bad,.badge.kev{color:var(--bad);background:var(--bad-bg);border-color:transparent;}')
  out.push('.badge.kev{font-weight:600}')
  out.push('.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(138px,1fr));gap:10px;margin:18px 0 8px}')
  out.push('.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px}')
  out.push('.stat .num{font-size:25px;font-weight:650;line-height:1.2}')
  out.push('.stat .num.ok{color:var(--ok)}.stat .num.warn{color:var(--warn)}.stat .num.bad{color:var(--bad)}')
  out.push('.stat .label{font-size:12px;color:var(--muted);margin-top:2px}')
  out.push('h2{font-size:16px;font-weight:650;margin:28px 0 10px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}')
  out.push('h2 .count{font-size:12px;font-weight:400;color:var(--muted)}')
  out.push('.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:12px;break-inside:avoid}')
  out.push('.gap-banner{background:var(--bad-bg);border:1px solid var(--bad);border-radius:12px;padding:12px 15px;margin:14px 0 6px}')
  out.push('.gap-banner .gap-title{color:var(--bad);font-weight:650;margin-bottom:4px}')
  out.push('.gap-banner ul{margin:6px 0 0;padding-left:18px;font-size:12.5px;word-break:break-word}')
  out.push('.note{background:var(--warn-bg);border:1px solid var(--warn);color:var(--warn);border-radius:10px;padding:9px 12px;margin:10px 0 0;font-size:12.5px}')
  out.push('.trend-svg{width:100%;height:auto;display:block}')
  out.push('.trend-legend{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:12px;color:var(--muted);margin-top:8px}')
  out.push('.trend-legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}')
  out.push('.mono{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:12.5px}')
  out.push('.muted{color:var(--muted)}')
  out.push('table.data{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:8px}')
  out.push('table.data th{text-align:left;color:var(--muted);font-weight:500;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}')
  out.push('table.data td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}')
  out.push('table.data tr:last-child td{border-bottom:0}')
  out.push('.diff-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px;font-size:13px}')
  out.push('.diff-list li{padding:8px 10px;border-radius:10px;background:var(--soft);border-left:3px solid var(--line);word-break:break-word}')
  out.push('.diff-list li.added{border-left-color:var(--bad)}.diff-list li.removed{border-left-color:var(--ok)}.diff-list li.changed{border-left-color:var(--warn)}')
  out.push('.empty{color:var(--muted);font-size:13px;margin:4px 0}')
  out.push('.scroll{overflow-x:auto}')
  out.push('footer{margin-top:30px;border-top:1px solid var(--line);padding-top:14px;color:var(--muted);font-size:12px}')
  out.push('footer ul{margin:6px 0 0;padding-left:18px}footer li{margin:3px 0}')
  out.push('@media print{body{background:#fff}.card,.stat{break-inside:avoid}.wrap{max-width:none;padding:0}}')
  out.push('</style>')
  out.push('</head>')
  out.push('<body>')
  out.push('<div class="wrap">')

  out.push('<header>')
  out.push('<p class="kicker">资产巡检趋势看板 · dsh-plugin-vuln-hunter</p>')
  out.push(`<h1>${esc(meta.scope)}</h1>`)
  out.push('<div class="sub">')
  out.push(`<span class="badge">授权编号 ${esc(meta.authorizationRef)}</span>`)
  out.push(`<span class="badge">授权人 ${esc(meta.authorizedBy)}</span>`)
  out.push(`<span class="badge">授权有效期 ${esc(meta.validFrom)} ~ ${esc(meta.validUntil)}</span>`)
  if (meta.expired) out.push('<span class="badge bad">授权已过期（仅历史数据）</span>')
  out.push(`<span class="badge">快照 ${snapshots.length} 次</span>`)
  out.push(
    `<span class="badge">${esc(shortTimeLabel(points[0].finishedAt))} ~ ${esc(shortTimeLabel(latestPoint.finishedAt))}</span>`,
  )
  out.push(`<span class="badge">看板生成 ${esc(formatLocalTime(meta.generatedAt))}</span>`)
  out.push('</div>')
  out.push('</header>')

  if (latestSummary.scopeGaps > 0) {
    out.push('<div class="gap-banner">')
    out.push(`<div class="gap-title">最近一次巡检存在 ${latestSummary.scopeGaps} 个范围缺口（公网地址未授权，未扫描）</div>`)
    out.push('<div>这些目标登记在授权范围内，但没有被扫描；若实际对公网开放，其上的 VNC/RDP、数据库、缓存、Docker API 等服务应视为紧急暴露。确认授权后请在对应资产设置 <span class="mono">"allowPublic": true</span> 并重新扫描。</div>')
    if (latestGaps.length > 0) {
      out.push('<ul>')
      for (const gap of latestGaps.slice(0, 8)) {
        out.push(`<li><b>${esc(gap.name)}</b> · <span class="mono">${esc(gap.target)} → ${esc(gap.address)}</span></li>`)
      }
      if (latestGaps.length > 8) out.push(`<li>…等 ${latestGaps.length} 个</li>`)
      out.push('</ul>')
    }
    out.push('</div>')
  }
  if (latestSummary.publicTargets > 0) {
    out.push(
      `<div class="note">最近一次巡检包含 ${latestSummary.publicTargets} 个公网目标（已授权）：其暴露服务与旧 TLS 协议等风险已按暴露面上调，最高为紧急。</div>`,
    )
  }

  const statCards = [
    ['快照次数', String(snapshots.length), ''],
    ['当前开放端口', String(latestSummary.openPorts), latestSummary.openPorts > 0 ? 'ok' : ''],
    ['最近新增端口', String(latestSummary.added ?? 0), (latestSummary.added ?? 0) > 0 ? 'bad' : ''],
    ['最近关闭端口', String(latestSummary.removed ?? 0), ''],
    ['紧急风险', String(riskCounts.critical), riskCounts.critical > 0 ? 'bad' : ''],
    ['高风险', String(riskCounts.high), riskCounts.high > 0 ? 'bad' : ''],
    ['中风险', String(riskCounts.medium), riskCounts.medium > 0 ? 'warn' : ''],
    ['EOL 问题', String(latestSummary.eolIssues), latestSummary.eolIssues > 0 ? 'warn' : ''],
    ['范围缺口', String(latestSummary.scopeGaps), latestSummary.scopeGaps > 0 ? 'bad' : ''],
    ['公网目标', String(latestSummary.publicTargets), latestSummary.publicTargets > 0 ? 'warn' : ''],
  ]
  out.push('<section class="stats">')
  for (const [label, num, cls] of statCards) {
    out.push(`<div class="stat"><div class="num ${cls}">${esc(num)}</div><div class="label">${esc(label)}</div></div>`)
  }
  out.push('</section>')

  out.push(`<h2>开放端口趋势 <span class="count">${snapshots.length} 次快照，当前 ${latestSummary.openPorts} 个开放端口</span></h2>`)
  out.push('<div class="card">')
  out.push(
    svgLineChart(points, {
      getValue: (p) => p.summary.openPorts,
      getLabel: (p) => formatLocalTime(p.finishedAt),
      color: 'var(--c-open)',
      unit: ' 个',
    }),
  )
  out.push('</div>')

  out.push('<h2>风险等级趋势 <span class="count">每次巡检的紧急 / 高 / 中 / 低风险项数</span></h2>')
  out.push('<div class="card">')
  out.push(svgStackedBars(points, riskSeries))
  out.push('<div class="trend-legend">')
  for (const s of riskSeries) {
    out.push(`<span><i style="background:${s.color}"></i>${esc(s.label)}风险（当前 ${esc(riskCounts[s.key] ?? 0)} 项）</span>`)
  }
  out.push('</div>')
  if (partialCount > 0) {
    out.push(`<p class="empty">注：有 ${partialCount} 次早期快照（v0.12 及更早版本）只保存了端口结果，未记录风险/EOL/范围缺口明细，按 0 展示。</p>`)
  }
  out.push('</div>')

  out.push(`<h2>最近一次变化 <span class="count">${previousRaw ? `对比 ${esc(formatLocalTime(previousRaw.finishedAt))}` : '仅 1 次快照'}</span></h2>`)
  out.push('<div class="card">')
  if (!previousRaw) {
    out.push('<p class="empty">目前只有 1 次快照，尚无历史可对比；后续巡检会自动计算新增/关闭/变化。</p>')
  } else if (latestDiff.added.length === 0 && latestDiff.removed.length === 0 && latestDiff.changed.length === 0) {
    out.push(`<p class="empty">与上次相比无变化，${esc(latestDiff.unchanged)} 个开放端口状态未变。</p>`)
  } else {
    out.push('<ul class="diff-list">')
    for (const item of latestDiff.added) {
      out.push(
        `<li class="added"><b>新增开放</b> ${esc(item.name)}（${esc(item.address)}）:${esc(item.port)} · ${esc(item.protocol || 'tcp')}${
          item.httpServer || item.banner ? ` · ${esc(item.httpServer || item.banner)}` : ''
        }</li>`,
      )
    }
    for (const item of latestDiff.removed) {
      out.push(
        `<li class="removed"><b>已关闭</b> ${esc(item.name)}（${esc(item.address)}）:${esc(item.port)} · 上次为 ${esc(item.protocol || 'tcp')}</li>`,
      )
    }
    for (const item of latestDiff.changed) {
      out.push(
        `<li class="changed"><b>指纹或状态变化</b> ${esc(item.name)}（${esc(item.address)}）:${esc(item.port)} · ${esc(item.changes.join('；'))}</li>`,
      )
    }
    out.push('</ul>')
    if (latestDiff.unchanged > 0) out.push(`<p class="empty">其余 ${esc(latestDiff.unchanged)} 个开放端口无变化。</p>`)
  }
  out.push('</div>')

  out.push(`<h2>快照时间线 <span class="count">共 ${snapshots.length} 次，最新在前</span></h2>`)
  out.push('<div class="card scroll"><table class="data"><thead><tr><th>巡检时间</th><th>开放端口</th><th>新增</th><th>关闭</th><th>变化</th><th>紧急</th><th>高</th><th>中</th><th>低</th><th>EOL</th><th>范围缺口</th><th>公网目标</th></tr></thead><tbody>')
  for (let i = points.length - 1; i >= 0; i -= 1) {
    const p = points[i]
    const s = p.summary
    const r = s.risks
    out.push('<tr>')
    out.push(`<td class="mono">${esc(formatLocalTime(p.finishedAt))}${s.partial ? ' <span class="muted">（早期）</span>' : ''}</td>`)
    out.push(`<td>${esc(s.openPorts)}</td>`)
    out.push(`<td>${esc(s.added)}</td>`)
    out.push(`<td>${esc(s.removed)}</td>`)
    out.push(`<td>${esc(s.changed)}</td>`)
    out.push(`<td>${esc(r.critical)}</td>`)
    out.push(`<td>${esc(r.high)}</td>`)
    out.push(`<td>${esc(r.medium)}</td>`)
    out.push(`<td>${esc(r.low)}</td>`)
    out.push(`<td>${esc(s.eolIssues)}</td>`)
    out.push(`<td>${esc(s.scopeGaps)}</td>`)
    out.push(`<td>${esc(s.publicTargets)}</td>`)
    out.push('</tr>')
  }
  out.push('</tbody></table></div>')

  out.push(`<h2>端口生命周期 <span class="count">${lifecycle.length} 个开放过的端口</span></h2>`)
  out.push('<div class="card scroll">')
  if (lifecycle.length === 0) {
    out.push('<p class="empty">所有快照中都没有发现开放端口。</p>')
  } else {
    out.push('<table class="data"><thead><tr><th>目标</th><th>地址:端口</th><th>当前状态</th><th>最近指纹</th><th>首次发现</th><th>最近发现</th><th>出现次数</th><th>指纹变化</th></tr></thead><tbody>')
    for (const row of lifecycle) {
      const statusClass = row.status === '最近新增' ? 'bad' : row.status === '最近关闭' ? 'warn' : 'ok'
      const fp = [row.protocol, row.httpServer || row.banner].filter(Boolean).join(' · ') || '—'
      out.push('<tr>')
      out.push(`<td>${esc(row.name)}</td>`)
      out.push(`<td class="mono">${esc(row.address)}:${esc(row.port)}</td>`)
      out.push(`<td><span class="badge ${statusClass}">${esc(row.status)}</span></td>`)
      out.push(`<td class="mono">${esc(fp)}</td>`)
      out.push(`<td class="mono">${esc(formatLocalTime(row.firstSeen))}</td>`)
      out.push(`<td class="mono">${esc(formatLocalTime(row.lastSeen))}</td>`)
      out.push(`<td>${esc(row.seenCount)}</td>`)
      out.push(`<td>${row.fingerprintChanges > 0 ? `${esc(row.fingerprintChanges)} 次` : '—'}</td>`)
      out.push('</tr>')
    }
    out.push('</tbody></table>')
  }
  out.push('</div>')

  out.push('<footer>')
  out.push(`<div>看板生成时间 ${esc(formatLocalTime(meta.generatedAt))} · 授权编号 ${esc(meta.authorizationRef)}${meta.historyPath ? ` · 历史快照 ${esc(meta.historyPath)}` : ''}</div>`)
  out.push('<ul>')
  out.push('<li>本看板仅汇总本地历史巡检快照，生成过程不发起任何网络请求；数据来自授权范围内的 TCP 连通性、TLS 证书、HTTP HEAD 响应头与横幅等非侵入式指纹信息。</li>')
  out.push('<li>未进行漏洞验证或利用、未发送攻击载荷、未尝试登录或绕过认证、未做目录爆破或压力测试。</li>')
  out.push('<li>快照最多保留最近 30 次；早期版本快照（无摘要）只统计开放端口，风险/EOL/缺口按 0 展示。</li>')
  out.push('<li>公网目标（已授权）的暴露服务与旧 TLS 协议等风险会按暴露面上调等级；未授权公网目标不扫描，作为范围缺口提示。</li>')
  out.push('<li>配置与暴露面风险基于自动指纹与启发式判断，可能受反向代理、自定义配置或认证网关影响，请结合人工核实。</li>')
  out.push('</ul>')
  out.push('</footer>')
  out.push('</div>')
  out.push('</body>')
  out.push('</html>')
  out.push('')
  return out.join('\n')
}

const ASSET_PORT_REF_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: { type: 'string' },
    target: { type: 'string' },
    address: { type: 'string' },
    port: { type: 'number' },
    protocol: { type: 'string' },
    httpStatus: { type: 'number' },
    httpServer: { type: 'string' },
    tlsSubject: { type: 'string' },
    tlsValidTo: { type: 'string' },
    banner: { type: 'string' },
  },
  required: ['name', 'target', 'address', 'port', 'protocol', 'httpStatus', 'httpServer', 'tlsSubject', 'tlsValidTo', 'banner'],
}

const ASSET_DIFF_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    baseline: { type: 'boolean' },
    previousAt: { type: 'string' },
    added: { type: 'array', items: ASSET_PORT_REF_SCHEMA },
    removed: { type: 'array', items: ASSET_PORT_REF_SCHEMA },
    changed: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          name: { type: 'string' },
          address: { type: 'string' },
          port: { type: 'number' },
          changes: { type: 'array', items: { type: 'string' } },
        },
        required: ['name', 'address', 'port', 'changes'],
      },
    },
    unchanged: { type: 'number' },
  },
  required: ['baseline', 'previousAt', 'added', 'removed', 'changed', 'unchanged'],
}

const ASSET_FINGERPRINT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: { type: 'string' },
    address: { type: 'string' },
    port: { type: 'number' },
    product: { type: 'string' },
    ecosystem: { type: 'string' },
    package: { type: 'string' },
    version: { type: 'string' },
    attributionSource: { type: 'string' },
    severity: { type: 'string' },
    vulnCount: { type: 'number' },
    kevCount: { type: 'number' },
    maxEpss: { type: 'string' },
    vulns: { type: 'array', items: VULN_SCHEMA },
    error: { type: 'string' },
  },
  required: [
    'name', 'address', 'port', 'product', 'ecosystem', 'package', 'version', 'attributionSource',
    'severity', 'vulnCount', 'kevCount', 'maxEpss', 'vulns', 'error',
  ],
}

const ASSET_EOL_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: { type: 'string' },
    address: { type: 'string' },
    port: { type: 'number' },
    product: { type: 'string' },
    slug: { type: 'string' },
    version: { type: 'string' },
    cycle: { type: 'string' },
    status: { type: 'string' },
    eolDate: { type: 'string' },
    extendedSupport: { type: 'string' },
    latest: { type: 'string' },
    latestReleaseDate: { type: 'string' },
    outdated: { type: 'boolean' },
    error: { type: 'string' },
    os: { type: 'boolean' },
  },
  required: [
    'name', 'address', 'port', 'product', 'slug', 'version', 'cycle', 'status', 'eolDate',
    'extendedSupport', 'latest', 'latestReleaseDate', 'outdated', 'error', 'os',
  ],
}

const ASSET_TLS_PROBE_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    negotiated: { type: 'string' },
    tls13: { type: 'string' },
    tls12: { type: 'string' },
    tls11: { type: 'string' },
    tls10: { type: 'string' },
    ssl3: { type: 'string' },
    ssl2: { type: 'string' },
    reason: { type: 'string' },
  },
  required: ['negotiated', 'tls13', 'tls12', 'tls11', 'tls10', 'ssl3', 'ssl2', 'reason'],
}

const ASSET_LOCAL_SURFACE_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    requested: { type: 'boolean' },
    available: { type: 'boolean' },
    source: { type: 'string' },
    reason: { type: 'string' },
    totals: {
      type: 'object',
      additionalProperties: false,
      properties: {
        listeners: { type: 'number' },
        all: { type: 'number' },
        loopback: { type: 'number' },
        specific: { type: 'number' },
      },
      required: ['listeners', 'all', 'loopback', 'specific'],
    },
    gaps: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          port: { type: 'number' },
          bind: { type: 'string' },
          processName: { type: 'string' },
          service: { type: 'string' },
        },
        required: ['port', 'bind', 'processName', 'service'],
      },
    },
  },
  required: ['requested', 'available', 'source', 'reason', 'totals', 'gaps'],
}

const ASSET_SCOPE_GAP_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: { type: 'string' },
    target: { type: 'string' },
    address: { type: 'string' },
    reason: { type: 'string' },
    level: { type: 'string' },
    title: { type: 'string' },
    detail: { type: 'string' },
  },
  required: ['name', 'target', 'address', 'reason', 'level', 'title', 'detail'],
}

const ASSET_RISK_COUNTS_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    critical: { type: 'number' },
    high: { type: 'number' },
    medium: { type: 'number' },
    low: { type: 'number' },
    info: { type: 'number' },
  },
  required: ['critical', 'high', 'medium', 'low', 'info'],
}

// ---------- Webhook 通知（企业微信 / 钉钉 / 飞书 / 通用 JSON） ----------

const WEBHOOK_TYPES = ['auto', 'wecom', 'dingtalk', 'feishu', 'generic']
const WEBHOOK_TYPE_LABEL = {
  wecom: '企业微信机器人',
  dingtalk: '钉钉机器人',
  feishu: '飞书机器人',
  generic: '通用 JSON',
}
const WEBHOOK_TIMEOUT_MS = 8000

function emptyAssetNotification() {
  return { attempted: false, sent: false, type: '', reasons: [], error: '' }
}

function detectWebhookType(url, requested) {
  const mode = String(requested ?? 'auto').trim().toLowerCase() || 'auto'
  if (!WEBHOOK_TYPES.includes(mode)) {
    throw new Error('webhookType 只支持 auto、wecom、dingtalk、feishu、generic')
  }
  if (mode !== 'auto') return mode
  const host = url.hostname.toLowerCase()
  if (host === 'qyapi.weixin.qq.com') return 'wecom'
  if (host === 'oapi.dingtalk.com') return 'dingtalk'
  if (host === 'open.feishu.cn' || host === 'open.larksuite.com') return 'feishu'
  return 'generic'
}

/** 校验 Webhook 参数；只做本地解析，不发任何请求。 */
function parseWebhookConfig(args) {
  const rawUrl = String(args?.webhook ?? '').trim()
  const secret = String(args?.webhookSecret ?? '').trim()
  if (!rawUrl) {
    if (secret) throw new Error('webhookSecret 需要与 webhook 一起使用')
    return null
  }
  let url
  try {
    url = new URL(rawUrl)
  } catch {
    throw new Error('webhook 需要是合法的 http:// 或 https:// URL')
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('webhook 只支持 http:// 或 https:// 地址')
  }
  const type = detectWebhookType(url, args?.webhookType)
  if (secret && type !== 'dingtalk' && type !== 'feishu') {
    throw new Error('webhookSecret（加签密钥）仅支持钉钉或飞书机器人；企业微信与通用 JSON 请留空')
  }
  return { url, type, secret, always: args?.webhookAlways === true }
}

function truncateBytes(value, maxBytes) {
  const text = String(value ?? '')
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  let out = ''
  let bytes = 0
  for (const ch of text) {
    const size = Buffer.byteLength(ch, 'utf8')
    if (bytes + size > maxBytes - 3) break
    out += ch
    bytes += size
  }
  return `${out}…`
}

/** 判断本次巡检是否有值得推送的变化或风险，返回原因列表（空数组表示无需推送）。 */
function collectWebhookReasons(result) {
  const reasons = []
  const diff = result.diff ?? emptyAssetDiff()
  if (!diff.baseline) {
    if (diff.added.length > 0) {
      reasons.push(
        `新增开放端口 ${diff.added.length} 个：${diff.added.slice(0, 5).map(describePortRef).join('；')}${diff.added.length > 5 ? ' 等' : ''}`,
      )
    }
    if (diff.changed.length > 0) {
      reasons.push(
        `指纹或状态变化 ${diff.changed.length} 个：${diff.changed
          .slice(0, 5)
          .map((item) => `${item.name}（${item.address}）:${item.port}（${item.changes.join('，')}）`)
          .join('；')}${diff.changed.length > 5 ? ' 等' : ''}`,
      )
    }
  }
  const certAlerts = []
  for (const item of result.results) {
    for (const port of item.ports) {
      if (port.tlsValidTo && port.tlsDaysLeft <= 30) {
        certAlerts.push(
          `${item.name}（${item.address}:${port.port}）证书${port.tlsDaysLeft < 0 ? '已过期' : '即将到期'}：${port.tlsValidTo}（剩余 ${port.tlsDaysLeft} 天）`,
        )
      }
    }
  }
  if (certAlerts.length > 0) {
    reasons.push(
      `TLS 证书提醒 ${certAlerts.length} 个：${certAlerts.slice(0, 5).join('；')}${certAlerts.length > 5 ? ' 等' : ''}`,
    )
  }
  const eolAlerts = (result.eolChecks ?? []).filter((check) => check.status === 'eol' || check.status === 'eol-soon')
  if (eolAlerts.length > 0) {
    reasons.push(
      `生命周期风险 ${eolAlerts.length} 个：${eolAlerts
        .slice(0, 5)
        .map(
          (check) =>
            check.os
              ? `${check.product}（${check.status === 'eol' ? '已停止维护' : '即将停止维护'}${check.eolDate ? ` ${check.eolDate}` : ''}）`
              : `${check.product} ${check.version}（${check.status === 'eol' ? '已停止维护' : '即将停止维护'}${check.eolDate ? ` ${check.eolDate}` : ''}）`,
        )
        .join('；')}${eolAlerts.length > 5 ? ' 等' : ''}`,
    )
  }
  const gaps = Array.isArray(result.scopeGaps) ? result.scopeGaps : []
  if (gaps.length > 0) {
    reasons.push(
      `范围缺口 ${gaps.length} 个（公网目标未授权未扫描）：${gaps
        .slice(0, 5)
        .map((gap) => `${gap.name}（${gap.target}→${gap.address}）`)
        .join('；')}${gaps.length > 5 ? ' 等' : ''}；若实际在公网，其暴露服务风险为紧急`,
    )
  }
  const urgentRisks = (result.risks ?? []).filter((risk) => risk.level === 'critical' || risk.level === 'high')
  if (urgentRisks.length > 0) {
    const criticalCount = urgentRisks.filter((risk) => risk.level === 'critical').length
    const highCount = urgentRisks.length - criticalCount
    const label = [
      criticalCount > 0 ? `紧急 ${criticalCount} 项` : '',
      highCount > 0 ? `高风险 ${highCount} 项` : '',
    ]
      .filter(Boolean)
      .join('、')
    reasons.push(
      `${label}：${urgentRisks
        .slice(0, 5)
        .map((risk) => `${risk.name}（${risk.address}${risk.port ? `:${risk.port}` : ''}）${risk.title}`)
        .join('；')}${urgentRisks.length > 5 ? ' 等' : ''}`,
    )
  }
  return reasons
}

function buildWebhookMarkdown(result, reasons, title) {
  const lines = [
    `**范围**：${cleanText(result.scope, 80)}`,
    `**授权编号**：${result.authorizationRef}`,
    `**时间**：${result.finishedAt}`,
    `**开放端口**：${result.openPorts} 个${
      result.diff.added.length > 0 ? `（较上次新增 ${result.diff.added.length} 个）` : ''
    }`,
  ]
  if ((result.scopeGaps ?? []).length > 0) {
    lines.push(`**范围缺口**：${result.scopeGaps.length} 个公网目标未授权、未扫描（确认授权后设置 allowPublic=true 并复扫）`)
  }
  if (reasons.length > 0) {
    lines.push('', '**需要关注**：')
    for (const reason of reasons) lines.push(`- ${cleanText(reason, 400)}`)
  } else {
    lines.push('', '本次巡检未发现新增端口、指纹变化、证书到期、EOL、范围缺口或高风险/紧急项。')
  }
  return truncateBytes(lines.join('\n'), 3200)
}

function buildGenericWebhookPayload(result, reasons, title, markdown) {
  const diff = result.diff ?? emptyAssetDiff()
  return {
    event: 'asset_scan',
    title,
    authorizationRef: result.authorizationRef,
    scope: result.scope,
    authorizedBy: result.authorizedBy,
    finishedAt: result.finishedAt,
    openPorts: result.openPorts,
    scopeGaps: (result.scopeGaps ?? []).map((gap) => ({
      name: gap.name,
      target: gap.target,
      address: gap.address,
      reason: gap.reason,
      level: gap.level,
      title: gap.title,
    })),
    newPorts: diff.added.map((item) => ({
      name: item.name,
      address: item.address,
      port: item.port,
      protocol: item.protocol,
      httpServer: item.httpServer,
    })),
    removedPorts: diff.removed.map((item) => ({ name: item.name, address: item.address, port: item.port })),
    changed: diff.changed.map((item) => ({
      name: item.name,
      address: item.address,
      port: item.port,
      changes: item.changes,
    })),
    risks: result.risks.slice(0, 20).map((risk) => ({
      name: risk.name,
      address: risk.address,
      port: risk.port,
      category: risk.category,
      level: risk.level,
      title: risk.title,
    })),
    eol: result.eolChecks
      .filter((check) => check.status === 'eol' || check.status === 'eol-soon')
      .map((check) => ({
        product: check.product,
        version: check.version,
        status: check.status,
        eolDate: check.eolDate,
      })),
    reasons,
    markdown,
  }
}

async function pushAssetWebhook(config, result, reasons) {
  // 隐私边界：Webhook 载荷永不含本机可执行文件路径 exePath
  result = {
    ...result,
    results: (result.results || []).map((item) => ({
      ...item,
      ports: (item.ports || []).map((port) => {
        const { exePath: _drop, ...rest } = port || {}
        return rest
      }),
    })),
    risks: (result.risks || []).map((risk) => ({
      ...risk,
      detail: String(risk.detail ?? '').replace(/，路径 [^。]*?。/g, '。'),
    })),
  }
  reasons = (reasons || []).map((reason) => String(reason).replace(/，路径 [^。]*?。/g, '。'))
  const title = `资产巡检${reasons.length > 0 ? '告警' : '日报'}｜${result.authorizationRef}`
  const markdown = buildWebhookMarkdown(result, reasons, title)
  const endpoint = new URL(config.url.toString())
  let payload
  if (config.type === 'wecom') {
    payload = { msgtype: 'markdown', markdown: { content: truncateBytes(`### ${title}\n${markdown}`, 3900) } }
  } else if (config.type === 'dingtalk') {
    payload = { msgtype: 'markdown', markdown: { title, text: `### ${title}\n\n${markdown}` } }
    if (config.secret) {
      const timestamp = Date.now()
      const sign = createHmac('sha256', config.secret).update(`${timestamp}\n${config.secret}`).digest('base64')
      endpoint.searchParams.set('timestamp', String(timestamp))
      endpoint.searchParams.set('sign', sign)
    }
  } else if (config.type === 'feishu') {
    payload = {
      msg_type: 'interactive',
      card: {
        config: { wide_screen_mode: true },
        header: {
          title: { tag: 'plain_text', content: title },
          template: reasons.length > 0 ? 'red' : 'blue',
        },
        elements: [{ tag: 'markdown', content: markdown }],
      },
    }
    if (config.secret) {
      const timestamp = String(Math.floor(Date.now() / 1000))
      const sign = createHmac('sha256', `${timestamp}\n${config.secret}`).update('').digest('base64')
      payload.timestamp = timestamp
      payload.sign = sign
    }
  } else {
    payload = buildGenericWebhookPayload(result, reasons, title, markdown)
  }
  let response
  try {
    response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=utf-8' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(WEBHOOK_TIMEOUT_MS),
    })
  } catch (error) {
    const cause = error?.cause?.code ?? error?.name ?? ''
    throw new Error(`请求失败（${cleanText(`${error?.message ?? error}${cause ? ` / ${cause}` : ''}`, 120)}）`)
  }
  const responseText = await response.text().catch(() => '')
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}${responseText ? `：${cleanText(responseText, 120)}` : ''}`)
  }
  let data = null
  try {
    data = JSON.parse(responseText)
  } catch {
    // 通用 Webhook 可能返回非 JSON，HTTP 2xx 即视为成功
  }
  if (data && typeof data === 'object') {
    const code = data.errcode ?? data.code ?? data.StatusCode
    if (typeof code === 'number' && code !== 0) {
      const message = data.errmsg ?? data.msg ?? data.StatusMessage ?? ''
      throw new Error(`平台返回错误码 ${code}${message ? `：${cleanText(message, 120)}` : ''}`)
    }
  }
}

const ASSET_NOTIFICATION_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    attempted: { type: 'boolean' },
    sent: { type: 'boolean' },
    type: { type: 'string' },
    reasons: { type: 'array', items: { type: 'string' } },
    error: { type: 'string' },
  },
  required: ['attempted', 'sent', 'type', 'reasons', 'error'],
}

const ASSET_RISK_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: { type: 'string' },
    address: { type: 'string' },
    port: { type: 'number' },
    category: { type: 'string' },
    level: { type: 'string' },
    title: { type: 'string' },
    detail: { type: 'string' },
  },
  required: ['name', 'address', 'port', 'category', 'level', 'title', 'detail'],
}

export const assetScanTool = {
  name: 'asset_scan',
  description:
    '在已获得书面授权的范围内，对登记在授权范围清单（JSON）中的资产做非侵入式盘点：TCP 端口连通性、TLS 证书与协商协议/套件、HTTP HEAD 响应头（含安全响应头）与简单服务横幅，识别配置与暴露面风险（旧 TLS 协议/弱加密套件、证书过期/即将到期/自签、缺失 HSTS/CSP 等安全响应头、VNC(RFB)/Redis/MongoDB/Docker API/Elasticsearch/Memcached 等疑似暴露、敏感端口开放），核对 OSV 漏洞与 endoflife.date 生命周期（EOL），可选生成 Markdown 报告或单文件 HTML 巡检卡片（output 以 .html 结尾）。硬性约束：只扫描清单列出的目标与端口；省略 confirm 时仅做 dry-run 预检、不发起任何网络请求；必须传入与清单中 authorizationRef 完全一致的 confirm 才会真正发包；清单需包含授权人、授权编号、有效期；拒绝云元数据/链路本地/组播地址和超出上限的网段；公网目标默认不扫描，并在 scopeGaps/risks 中列为“范围缺口”明确告警，必须在资产上设置 allowPublic=true 或清单级 allowPublicTargets=true 才放行（放行后公网目标的暴露服务/旧 TLS 等风险上调，最高为 critical 紧急）；单次最多 64 个目标、24 端口/目标、1200 次连接。只做连通性与指纹识别，不做漏洞验证、不发送攻击载荷、不尝试登录或绕过认证、不做目录爆破或压力测试。每次实际扫描会保存历史快照（含摘要用于趋势看板）并与上次结果对比（新增开放端口、已关闭端口、指纹/状态变化），还会把识别到的服务指纹版本（映射表覆盖 Jetty、Undertow、Gunicorn、Werkzeug、Twisted Web、CherryPy、Waitress、Tornado、aiohttp、Uvicorn、Daphne、mod_wsgi、Meinheld、WEBrick、Phusion Passenger、Cowboy 等；nginx、Apache、IIS、PHP、OpenSSH、OpenResty、Tomcat/Coyote 等标注为未覆盖）交给 OSV 核对已知漏洞。当用户要求巡检自有资产、盘点开放端口、识别服务指纹、对比新增端口或做定时巡检时调用；需要跨多次巡检的趋势看板时配合 asset_dashboard 生成。可选把结果推送到 Webhook：按域名自动识别企业微信、钉钉、飞书机器人，其他地址发送通用 JSON；默认仅在有新增开放端口、指纹变化、证书 30 天内到期、EOL 风险、范围缺口或高风险/紧急项时推送，也可设为每次都推送（巡检日报）。可选能力：清单开启 allowLocalSurface / 资产 localSurface 时可采集本机监听面（端口→进程/服务/文件版本，失败可改用 localListenersPath 提供的导出 JSON），合并到开放端口并对比授权清单给出“监听面大于授权清单”覆盖风险，回环监听不计为暴露面，Webhook 永不包含 exePath；对 TLS 端口默认追加 TLS 1.0/1.1 锁定版本三态探测（legacyTlsProbe，可关闭）；deepProbe=true 时对已确认的 Redis/Memcached/Docker API/Elasticsearch 端口发一次标准只读版本查询；指纹提取支持 本机二进制 / Server / 横幅 / probeVersion / X-Runtime / X-Generator / X-AspNet / 证书多信源并记录 attributionSource，未纳入 OSV 核对的条目带原因分类；EOL 覆盖扩充到 30+ 产品并支持 Windows / Ubuntu / Debian 本机操作系统生命周期，无法判定时写入 eolUnknown。',
  parameters: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: '授权范围清单 JSON 文件路径（支持相对或绝对路径）',
      },
      confirm: {
        type: 'string',
        description:
          '授权确认：必须与授权范围清单里的 authorizationRef 完全一致才会真正执行扫描；省略时只做 dry-run 预检，不发送任何网络请求',
      },
      output: {
        type: 'string',
        description:
          '可选。扫描完成后生成的巡检报告路径：以 .md 结尾写 Markdown 报告，以 .html 结尾写单文件 HTML 巡检卡片（可离线在浏览器打开，支持深色模式与打印）；仅在 confirm 生效并实际扫描时写入',
      },
      history: {
        type: 'boolean',
        description:
          '可选，默认 true。是否把本次扫描写入历史快照（授权清单同目录 .vuln-hunter-history/），并与上一次扫描对比新增/关闭端口及指纹变化；设为 false 则不写快照、不做对比',
      },
      webhook: {
        type: 'string',
        description:
          '可选。巡检完成后推送的 Webhook 地址（http/https）。按域名自动识别企业微信（qyapi.weixin.qq.com）、钉钉（oapi.dingtalk.com）、飞书（open.feishu.cn）机器人，其他地址发送通用 JSON。仅在 confirm 生效并实际扫描时推送；推送失败不影响扫描结果，错误写入 notification.error',
      },
      webhookType: {
        type: 'string',
        enum: ['auto', 'wecom', 'dingtalk', 'feishu', 'generic'],
        description: '可选，默认 auto。强制指定 Webhook 平台格式；本机或内网机器人可用它指定 wecom / dingtalk / feishu / generic',
      },
      webhookSecret: {
        type: 'string',
        description:
          '可选。钉钉或飞书机器人开启“加签”时的密钥（只与 webhook 一起使用，不会写入输出）；企业微信与通用 JSON 不支持，请留空',
      },
      webhookAlways: {
        type: 'boolean',
        description:
          '可选，默认 false。false 时仅在有新增开放端口、指纹变化、证书 30 天内到期、EOL 风险或高风险项时推送；true 时每次扫描都推送（适合做巡检日报）',
      },
      includePaths: {
        type: 'boolean',
        description:
          '可选，默认 false。仅当清单开启本机监听面归属（allowLocalSurface / localSurface）时有效：为 true 才把进程可执行文件路径 exePath 写入 JSON 结果与文件报告；无论是否开启，exePath 永不进入 Webhook 载荷',
      },
      legacyTlsProbe: {
        type: 'boolean',
        description:
          '可选，默认 true。对已确认支持 TLS 的端口追加 TLS 1.0 / 1.1 的锁定版本只读握手探测（客户端使用 @SECLEVEL=0 才能真实发起旧协议握手），区分 enabled / refused / not-probeable / indeterminate；SSLv2/SSLv3 无法由 Node/OpenSSL 3.x 发起，固定标注 not-probeable',
      },
      deepProbe: {
        type: 'boolean',
        description:
          '可选，默认 false。对已由响应头/横幅确认的 Redis、Memcached、Docker Remote API、Elasticsearch 端口发送一次对应协议的标准只读版本查询（Redis INFO server、Memcached version、Docker GET /version、Elasticsearch GET /），用于把“端口开着但无版本”变成可进入 OSV/EOL 的产品版本；不做认证、不发畸形包或攻击载荷',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        mode: { type: 'string' },
        scope: { type: 'string' },
        authorizedBy: { type: 'string' },
        authorizationRef: { type: 'string' },
        validFrom: { type: 'string' },
        validUntil: { type: 'string' },
        plannedHosts: { type: 'number' },
        plannedChecks: { type: 'number' },
        executedChecks: { type: 'number' },
        openPorts: { type: 'number' },
        results: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            properties: {
              name: { type: 'string' },
              target: { type: 'string' },
              address: { type: 'string' },
              isPublic: { type: 'boolean' },
              checkedPorts: { type: 'number' },
              ports: {
                type: 'array',
                items: {
                  type: 'object',
                  additionalProperties: false,
                  properties: {
                    port: { type: 'number' },
                    protocol: { type: 'string' },
                    httpStatus: { type: 'number' },
                    httpServer: { type: 'string' },
                    tlsSubject: { type: 'string' },
                    tlsIssuer: { type: 'string' },
                    tlsValidTo: { type: 'string' },
                    tlsDaysLeft: { type: 'number' },
                    tlsProtocol: { type: 'string' },
                    tlsCipher: { type: 'string' },
                    missingSecurityHeaders: { type: 'array', items: { type: 'string' } },
                    banner: { type: 'string' },
                    tlsOnly: { type: 'string' },
                    tlsProbe: ASSET_TLS_PROBE_SCHEMA,
                    probeVersion: { type: 'string' },
                    bind: { type: 'string' },
                    processName: { type: 'string' },
                    service: { type: 'string' },
                    exePath: { type: 'string' },
                    fileVersion: { type: 'string' },
                    product: { type: 'string' },
                    company: { type: 'string' },
                    httpRuntime: { type: 'string' },
                    httpGenerator: { type: 'string' },
                    httpAspNet: { type: 'string' },
                    httpJenkins: { type: 'string' },
                  },
                  required: [
                    'port',
                    'protocol',
                    'httpStatus',
                    'httpServer',
                    'tlsSubject',
                    'tlsIssuer',
                    'tlsValidTo',
                    'tlsDaysLeft',
                    'tlsProtocol',
                    'tlsCipher',
                    'missingSecurityHeaders',
                    'banner',
                  ],
                },
              },
            },
            required: ['name', 'target', 'address', 'isPublic', 'checkedPorts', 'ports'],
          },
        },
        skipped: { type: 'array', items: { type: 'string' } },
        scopeGaps: { type: 'array', items: ASSET_SCOPE_GAP_SCHEMA },
        warnings: { type: 'array', items: { type: 'string' } },
        outputPath: { type: 'string' },
        startedAt: { type: 'string' },
        finishedAt: { type: 'string' },
        diff: ASSET_DIFF_SCHEMA,
        historyPath: { type: 'string' },
        fingerprintChecks: { type: 'array', items: ASSET_FINGERPRINT_SCHEMA },
        fingerprintUnmapped: { type: 'array', items: { type: 'string' } },
        risks: { type: 'array', items: ASSET_RISK_SCHEMA },
        eolChecks: { type: 'array', items: ASSET_EOL_SCHEMA },
        eolUnsupported: { type: 'array', items: { type: 'string' } },
        eolUnknown: { type: 'array', items: { type: 'string' } },
        localSurface: ASSET_LOCAL_SURFACE_SCHEMA,
        deepProbes: { type: 'array', items: { type: 'string' } },
        notification: ASSET_NOTIFICATION_SCHEMA,
      },
      required: [
        'text',
        'mode',
        'scope',
        'authorizedBy',
        'authorizationRef',
        'validFrom',
        'validUntil',
        'plannedHosts',
        'plannedChecks',
        'executedChecks',
        'openPorts',
        'results',
        'skipped',
        'scopeGaps',
        'warnings',
        'outputPath',
        'startedAt',
        'finishedAt',
        'diff',
        'historyPath',
        'fingerprintChecks',
        'fingerprintUnmapped',
        'risks',
        'eolChecks',
        'eolUnsupported',
        'eolUnknown',
        'localSurface',
        'deepProbes',
        'notification',
      ],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'asset-scan',
      mode: value.mode,
      authorizationRef: value.authorizationRef,
      plannedHosts: value.plannedHosts,
      openPorts: value.openPorts,
      newPorts: value.diff.added.length,
      fingerprintHits: value.fingerprintChecks.filter((check) => check.vulnCount > 0).length,
      criticalRisks: value.risks.filter((risk) => risk.level === 'critical').length,
      highRisks: value.risks.filter((risk) => risk.level === 'high').length,
      scopeGaps: value.scopeGaps.length,
      eolIssues: value.eolChecks.filter((check) => check.status === 'eol' || check.status === 'eol-soon').length,
    }),
  },
  async execute(args, exec) {
    const rawPath = String(args?.path ?? '').trim()
    if (!rawPath) throw new Error('asset_scan 需要 path 参数（授权范围清单 JSON 的路径）')
    const confirm = String(args?.confirm ?? '').trim()
    const outputRaw = String(args?.output ?? '').trim()
    const webhookConfig = parseWebhookConfig(args)
    if (outputRaw && !confirm) {
      throw new Error('output 仅在确认并实际扫描时写入：请先完成 dry-run 预检并传入 confirm=authorizationRef')
    }
    const scopePath = resolve(rawPath)
    let raw
    try {
      raw = await readFile(scopePath, 'utf8')
    } catch (error) {
      throw new Error(`读取授权范围文件失败：${scopePath}（${error?.code ?? error?.message ?? error}）`)
    }
    let data
    try {
      data = JSON.parse(raw)
    } catch (error) {
      throw new Error(`授权范围文件不是合法 JSON：${error?.message ?? error}`)
    }
    const plan = parseScopeData(data, new Date(), {
      legacyTlsProbe: args?.legacyTlsProbe !== false,
      deepProbe: args?.deepProbe === true,
      forScan: true,
    })
    const dryLocalSurface = {
      requested: plan.localSurfaceRequested,
      available: false,
      source: 'none',
      reason: plan.localSurfaceRequested
        ? 'dry-run 预检未采集本机监听面，确认扫描后才会采集'
        : '未启用本机监听面归属（清单需设置 allowLocalSurface 或资产设置 localSurface）',
      totals: { listeners: 0, all: 0, loopback: 0, specific: 0 },
      gaps: [],
    }
    const planLines = plan.assets.map(
      (asset) => `${asset.name}（${asset.address || `${asset.target}，域名执行时解析`}${asset.isPublic ? '，公网' : ''}）：端口 ${asset.ports.join(', ')}`,
    )
    const gapText = summarizeScopeGaps(plan.scopeGaps)

    if (!confirm) {
      const now = new Date().toISOString()
      const text =
        `授权预检通过（dry-run，未发送任何网络请求）：范围「${plan.scope}」，授权人 ${plan.authorizedBy}，授权编号 ${plan.authorizationRef}，有效期 ${plan.validFrom} ~ ${plan.validUntil}。` +
        `计划扫描 ${plan.plannedHosts} 个目标、${plan.plannedChecks} 次 TCP 连接：${planLines.join('；') || '（无可扫描目标）'}。` +
        (gapText ? `${gapText}` : '') +
        (webhookConfig
          ? `已配置 Webhook（${WEBHOOK_TYPE_LABEL[webhookConfig.type]}），dry-run 不会推送，确认扫描后才会发送。`
          : '') +
        (plan.warnings.length > 0 ? `注意：${plan.warnings.join('；')}。` : '') +
        (plan.assets.length === 0
          ? `当前没有可扫描目标：请先关闭范围缺口（在对应资产设置 "allowPublic": true 或清单级 "allowPublicTargets": true，并确认已获授权）后再扫描。`
          : `请向用户确认后再以 confirm="${plan.authorizationRef}" 调用，届时才会真正发包。`)
      return {
        text,
        mode: 'dry-run',
        scope: plan.scope,
        authorizedBy: plan.authorizedBy,
        authorizationRef: plan.authorizationRef,
        validFrom: plan.validFrom,
        validUntil: plan.validUntil,
        plannedHosts: plan.plannedHosts,
        plannedChecks: plan.plannedChecks,
        executedChecks: 0,
        openPorts: 0,
        results: [],
        skipped: [],
        scopeGaps: plan.scopeGaps,
        warnings: plan.warnings,
        outputPath: '',
        startedAt: now,
        finishedAt: now,
        diff: emptyAssetDiff(),
        historyPath: '',
        fingerprintChecks: [],
        fingerprintUnmapped: [],
        risks: [],
        eolChecks: [],
        eolUnsupported: [],
        eolUnknown: [],
        localSurface: dryLocalSurface,
        deepProbes: [],
        notification: emptyAssetNotification(),
      }
    }
    if (confirm !== plan.authorizationRef) {
      throw new Error(
        '授权确认不匹配：confirm 必须与授权范围清单中的 authorizationRef 完全一致；未发送任何网络请求',
      )
    }
    // 报告输出路径在发包前就校验，避免后缀写错时已经扫完网络、写入快照后才报错
    let reportPath = ''
    let reportIsHtml = false
    if (outputRaw) {
      reportPath = resolve(outputRaw)
      reportIsHtml = /\.(html|htm)$/i.test(reportPath)
      if (!reportIsHtml && !/\.(md|markdown)$/i.test(reportPath)) {
        throw new Error('报告输出路径需要以 .md 或 .html 结尾')
      }
    }

    const started = new Date()
    // 先把域名全部解析并校验完，再发包，避免“扫到一半才发现越界”
    const targets = []
    const skipped = []
    const scopeGaps = [...plan.scopeGaps]
    const resolutionWarnings = []
    let resolvedPublic = 0
    for (const asset of plan.assets) {
      if (asset.address) {
        targets.push({ ...asset })
        continue
      }
      let addresses = []
      try {
        const resolved = await lookup(asset.target, { all: true, verbatim: true })
        addresses = [...new Set(resolved.map((item) => item.address))].slice(0, ASSET_MAX_RESOLVE)
      } catch (error) {
        skipped.push(`${asset.name}（${asset.target}）：域名解析失败（${error?.code ?? error?.message ?? error}）`)
        continue
      }
      if (addresses.length === 0) {
        skipped.push(`${asset.name}（${asset.target}）：域名未解析到地址`)
        continue
      }
      for (const address of addresses) {
        const blocked = disallowedReason(address)
        if (blocked) {
          throw new Error(
            `域名 ${asset.target} 解析到禁止扫描的地址 ${address}（${blocked}），已中止，未发送扫描请求`,
          )
        }
        const publicAddress = isPublicIp(address)
        if (publicAddress && !asset.allowPublic) {
          // 域名解析到公网地址但未授权：同样不扫描、列入范围缺口，不拖垮其他目标
          if (!scopeGaps.some((gap) => gap.target === asset.target && gap.address === address)) {
            scopeGaps.push(publicScopeGap(asset.name, asset.target, address))
          }
          continue
        }
        if (publicAddress) resolvedPublic += 1
        targets.push({ ...asset, address, sni: asset.target, isPublic: publicAddress })
      }
    }
    if (resolvedPublic > 0) {
      resolutionWarnings.push(
        `域名解析后包含 ${resolvedPublic} 个公网地址目标（已授权扫描）：公网直接暴露的服务/旧 TLS 等风险等级将上调，最高为紧急`,
      )
    }
    if (targets.length > ASSET_MAX_HOSTS) {
      throw new Error(`域名解析后目标数量超限：${targets.length} 个，单次最多 ${ASSET_MAX_HOSTS} 个`)
    }
    const jobs = targets.flatMap((target) => target.ports.map((port) => ({ target, port })))
    if (jobs.length > ASSET_MAX_CHECKS) {
      throw new Error(`域名解析后连接次数超限：${jobs.length} 次，单次最多 ${ASSET_MAX_CHECKS} 次`)
    }
    // 本机监听面归属（可选）：任何失败只降级为 unavailable，不中断扫描
    const includePaths = args?.includePaths === true
    let localSurfaceCtx = { output: dryLocalSurface, byPort: null, os: null }
    if (plan.localSurfaceRequested) {
      const explicitPath =
        targets
          .filter((target) => target.localSurface === true)
          .map((target) => target.localListenersPath)
          .find(Boolean) ||
        plan.localListenersPath ||
        ''
      try {
        localSurfaceCtx = await collectLocalSurface({
          requested: true,
          localListenersPath: explicitPath ? resolve(dirname(scopePath), explicitPath) : '',
        })
      } catch (error) {
        localSurfaceCtx = {
          output: {
            requested: true,
            available: false,
            source: 'unavailable',
            reason: `本机监听面采集异常：${error?.message ?? error}`,
            totals: { listeners: 0, all: 0, loopback: 0, specific: 0 },
            gaps: [],
          },
          byPort: null,
          os: null,
        }
      }
    }
    // 连接预算：先用基础探测占满 jobs，剩余预算按“公网目标 > 可能的 TLS 端口 > 其它”顺序分配给旧协议探测与深度版本查询
    const scheduledJobs = [...jobs].sort(
      (a, b) =>
        Number(b.target.isPublic === true) - Number(a.target.isPublic === true) ||
        Number(isLikelyTlsPort(b.port)) - Number(isLikelyTlsPort(a.port)),
    )
    const budget = { remaining: Math.max(0, ASSET_MAX_CHECKS - jobs.length) }
    let extraChecks = 0
    const deepProbes = []
    const deepProbeNotes = []
    const probeOptions = {
      legacyTlsProbe: plan.legacyTlsProbe,
      deepProbe: plan.deepProbe,
      takeProbe: () => {
        if (budget.remaining <= 0) return false
        budget.remaining -= 1
        return true
      },
      onExtraCheck: () => {
        extraChecks += 1
      },
      onDeepProbe: (usage) => {
        if (!deepProbes.includes(usage)) deepProbes.push(usage)
      },
      onDeepProbeNote: (note) => {
        if (!deepProbeNotes.includes(note)) deepProbeNotes.push(note)
      },
    }
    const outcomes = await mapLimit(scheduledJobs, ASSET_CONCURRENCY, async (job) => {
      if (exec?.signal?.aborted) throw new Error('扫描已取消')
      return { job, probe: await probePort(job.target.address, job.port, job.target.sni || '', probeOptions) }
    })
    const results = targets.map((target) => ({
      name: target.name,
      target: target.target,
      address: target.address,
      isPublic: target.isPublic === true,
      checkedPorts: target.ports.length,
      ports: outcomes
        .filter((item) => item.job.target === target && item.probe.open)
        .map((item) => item.probe.entry)
        .sort((a, b) => a.port - b.port),
    }))
    const localSurfaceOut = localSurfaceCtx.output
    let localSurfaceCoverage = null
    if (localSurfaceCtx.byPort) {
      results.forEach((item, index) => {
        // 只把本机监听归属合并到显式开启 localSurface 的目标，避免把本机进程信息误挂到远程主机
        if (targets[index]?.localSurface !== true) return
        for (const port of item.ports) {
          const listener = pickLocalListener(localSurfaceCtx.byPort, port.port, item.address)
          if (listener) applyLocalListenerToPort(port, listener, includePaths)
        }
      })
      localSurfaceCoverage = computeLocalSurfaceGaps(localSurfaceCtx.byPort, plan)
      localSurfaceOut.gaps = localSurfaceCoverage.gaps
    }
    const finished = new Date()
    const openPorts = results.reduce((sum, item) => sum + item.ports.length, 0)
    const durationMs = finished.getTime() - started.getTime()
    const detailLines = results
      .filter((item) => item.ports.length > 0)
      .map((item) => `${item.name}（${item.address}）：${item.ports.map(describePortEntry).join('；')}`)

    const warnings = [...plan.warnings, ...resolutionWarnings]
    const useHistory = args?.history !== false
    let diff = emptyAssetDiff()
    let historyPath = ''
    let historyFile = ''
    let trend = []
    if (useHistory && targets.length > 0) {
      historyFile = assetHistoryFile(scopePath)
      let previous = null
      try {
        const snapshots = await readAssetHistory(historyFile)
        previous = snapshots.length > 0 ? snapshots[snapshots.length - 1] : null
        trend = snapshots.map(normalizeSnapshotSummary)
      } catch (error) {
        warnings.push(`读取历史快照失败（${error?.code ?? error?.message ?? error}），本次不做对比`)
      }
      diff = previous
        ? diffAssetSnapshots(previous, results)
        : { baseline: true, previousAt: '', added: [], removed: [], changed: [], unchanged: 0 }
    } else if (useHistory && targets.length === 0) {
      warnings.push('本次没有可扫描目标（目标全部为范围缺口或解析失败），未写入历史快照')
    }
    let fingerprintChecks = []
    let fingerprintUnmapped = []
    try {
      const fp = await checkAssetFingerprints(results, exec?.signal)
      fingerprintChecks = fp.checks
      fingerprintUnmapped = fp.unmapped
    } catch (error) {
      warnings.push(`服务指纹 OSV 核对失败（${cleanText(error?.message ?? String(error), 100)}）`)
    }
    let eolChecks = []
    let eolUnsupported = []
    let eolUnknown = []
    try {
      const eol = await checkAssetEol(results, exec?.signal)
      eolChecks = eol.checks
      eolUnsupported = eol.unsupported
      eolUnknown = [...eol.unknown]
    } catch (error) {
      warnings.push(`生命周期（EOL）核对失败（${cleanText(error?.message ?? String(error), 100)}）`)
    }
    // 本机操作系统生命周期核对（依赖 localSurface 采集到的 OS 信息）
    if (localSurfaceCtx.os) {
      try {
        const osEol = await checkOsEol(localSurfaceCtx.os, exec?.signal)
        eolChecks = [...eolChecks, ...osEol.checks]
        eolUnknown = [...eolUnknown, ...osEol.unknown]
      } catch (error) {
        warnings.push(`本机操作系统生命周期核对失败（${cleanText(error?.message ?? String(error), 100)}）`)
      }
    }
    if (deepProbeNotes.length > 0) warnings.push(...deepProbeNotes)
    const publicHost = results.some((item) => item.isPublic === true)
    const risks = sortRisks([
      ...results.flatMap((item) => item.ports.flatMap((port) => collectPortRisks(item, port))),
      ...eolRisks(eolChecks, { publicHost }),
      ...gapRisks(scopeGaps),
      ...coverageRisk(localSurfaceOut, localSurfaceCoverage),
    ])
    if (historyFile) {
      try {
        const summary = buildSnapshotSummary({
          openPorts,
          results,
          risks,
          eolChecks,
          scopeGaps,
          diff,
          executedChecks: jobs.length + extraChecks,
        })
        // 历史快照不保存本机可执行文件路径（exePath 仅用于本次显式开启 includePaths 的报告）
        const historyResults = results.map((item) => ({
          ...item,
          ports: item.ports.map((port) => {
            const { exePath: _drop, ...rest } = port
            return rest
          }),
        }))
        await appendAssetHistory(historyFile, {
          finishedAt: finished.toISOString(),
          startedAt: started.toISOString(),
          authorizationRef: plan.authorizationRef,
          scope: plan.scope,
          results: historyResults,
          scopeGaps,
          summary,
        })
        historyPath = historyFile
        trend = [...trend, { finishedAt: finished.toISOString(), summary }]
      } catch (error) {
        warnings.push(`写入历史快照失败（${error?.code ?? error?.message ?? error}）`)
      }
    }

    const diffText = describeDiff(diff)
    const fingerprintText = summarizeFingerprintChecks(fingerprintChecks, fingerprintUnmapped)
    const riskText = summarizeRisks(risks)
    const eolText = summarizeEol(eolChecks, eolUnsupported, eolUnknown)
    const scopeGapText = summarizeScopeGaps(scopeGaps)
    const localSurfaceText = summarizeLocalSurface(localSurfaceOut)
    const deepProbeText =
      deepProbes.length > 0 ? `只读协议版本查询（deepProbe）：${deepProbes.join('；')}。` : ''
    const text =
      `授权扫描完成（授权编号 ${plan.authorizationRef}，范围「${plan.scope}」，耗时 ${(durationMs / 1000).toFixed(1)}s）：` +
      `扫描 ${targets.length} 个目标 / ${jobs.length} 次连接，${openPorts} 个端口开放。` +
      (scopeGapText ? `${scopeGapText}` : '') +
      (localSurfaceText ? `${localSurfaceText}` : '') +
      (detailLines.length > 0 ? `开放端口：${detailLines.join('；')}。` : '未发现开放端口。') +
      (diffText ? `巡检对比：${diffText}` : '') +
      riskText +
      eolText +
      fingerprintText +
      deepProbeText +
      (skipped.length > 0 ? `跳过：${skipped.join('；')}。` : '') +
      (warnings.length > 0 ? `注意：${warnings.join('；')}。` : '') +
      '本次仅做 TCP 连通、TLS 证书、HTTP HEAD 响应头、横幅与显式开启的只读版本查询，未做漏洞验证或利用；结果仅代表扫描时间点的状态。'

    const result = {
      text,
      mode: 'scanned',
      scope: plan.scope,
      authorizedBy: plan.authorizedBy,
      authorizationRef: plan.authorizationRef,
      validFrom: plan.validFrom,
      validUntil: plan.validUntil,
      plannedHosts: plan.plannedHosts,
      plannedChecks: plan.plannedChecks,
      executedChecks: jobs.length + extraChecks,
      openPorts,
      results,
      skipped,
      scopeGaps,
      warnings,
      outputPath: '',
      startedAt: started.toISOString(),
      finishedAt: finished.toISOString(),
      diff,
      historyPath,
      fingerprintChecks,
      fingerprintUnmapped,
      risks,
      eolChecks,
      eolUnsupported,
      eolUnknown,
      localSurface: localSurfaceOut,
      deepProbes,
      notification: emptyAssetNotification(),
    }
    if (reportPath) {
      try {
        await mkdir(dirname(reportPath), { recursive: true })
        await writeFile(
          reportPath,
          reportIsHtml ? buildAssetHtml(result, trend) : buildAssetMarkdown(result, trend),
          'utf8',
        )
      } catch (error) {
        throw new Error(`写入资产扫描报告失败：${reportPath}（${error?.code ?? error?.message ?? error}）`)
      }
      result.outputPath = reportPath
      result.text = `${text}${reportIsHtml ? '巡检卡片已写入' : '报告已写入'}：${reportPath}。`
    }
    if (webhookConfig) {
      const reasons = collectWebhookReasons(result)
      result.notification = { attempted: false, sent: false, type: webhookConfig.type, reasons, error: '' }
      if (reasons.length > 0 || webhookConfig.always) {
        result.notification.attempted = true
        try {
          await pushAssetWebhook(webhookConfig, result, reasons)
          result.notification.sent = true
          result.text = `${result.text}Webhook 已推送（${WEBHOOK_TYPE_LABEL[webhookConfig.type]}）。`
        } catch (error) {
          result.notification.error = cleanText(error?.message ?? String(error), 160)
          result.text = `${result.text}Webhook 推送失败（${result.notification.error}）；扫描结果不受影响。`
        }
      } else {
        result.text = `${result.text}Webhook 已配置（${WEBHOOK_TYPE_LABEL[webhookConfig.type]}），本次无新增端口、指纹变化、证书到期、EOL、范围缺口或高风险/紧急项，未推送。`
      }
    }
    return result
  },
}

// ---------- 资产清单导出（asset_inventory） ----------
// 只读取本地授权清单与巡检历史快照并写出一个导出文件，不发起任何网络请求。

const INVENTORY_COLUMNS = [
  ['name', '资产名称'],
  ['target', '目标'],
  ['address', '地址'],
  ['port', '端口'],
  ['protocol', '协议'],
  ['httpStatus', 'HTTP状态'],
  ['httpServer', '服务指纹'],
  ['tlsSubject', 'TLS证书主题'],
  ['tlsValidTo', 'TLS到期'],
  ['tlsDaysLeft', '证书剩余天数'],
  ['banner', '服务横幅'],
  ['status', '状态'],
  ['firstSeen', '首次发现'],
  ['lastSeen', '最近发现'],
]

const INVENTORY_MARKDOWN_KEYS = [
  'name',
  'target',
  'address',
  'port',
  'protocol',
  'httpStatus',
  'httpServer',
  'tlsSubject',
  'tlsValidTo',
  'status',
  'firstSeen',
  'lastSeen',
]

const INVENTORY_ROW_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: { type: 'string' },
    target: { type: 'string' },
    address: { type: 'string' },
    port: { type: 'number' },
    protocol: { type: 'string' },
    httpStatus: { type: 'number' },
    httpServer: { type: 'string' },
    tlsSubject: { type: 'string' },
    tlsValidTo: { type: 'string' },
    tlsDaysLeft: { type: 'number' },
    banner: { type: 'string' },
    status: { type: 'string' },
    firstSeen: { type: 'string' },
    lastSeen: { type: 'string' },
  },
  required: [
    'name',
    'target',
    'address',
    'port',
    'protocol',
    'httpStatus',
    'httpServer',
    'tlsSubject',
    'tlsValidTo',
    'tlsDaysLeft',
    'banner',
    'status',
    'firstSeen',
    'lastSeen',
  ],
}

/** CSV 单元格：转义逗号/引号/换行，并对以 = + - @ 开头的文本加前缀，避免被表格软件当作公式执行。 */
function csvCell(value) {
  let text = String(value ?? '')
  if (/^[=+\-@]/.test(text)) text = `'${text}`
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

function inventoryRow(asset, address, port, status, snapshots) {
  if (!port) {
    return {
      name: asset.name,
      target: asset.target,
      address,
      port: 0,
      protocol: '',
      httpStatus: 0,
      httpServer: '',
      tlsSubject: '',
      tlsValidTo: '',
      tlsDaysLeft: 0,
      banner: '',
      status,
      firstSeen: '',
      lastSeen: '',
    }
  }
  let firstSeen = ''
  let lastSeen = ''
  for (const snap of snapshots) {
    const found = (Array.isArray(snap.results) ? snap.results : []).some(
      (item) =>
        (item.address === address || (!asset.address && item.target === asset.target)) &&
        (Array.isArray(item.ports) ? item.ports : []).some((p) => Number(p.port) === Number(port.port)),
    )
    if (found) {
      if (!firstSeen) firstSeen = snap.finishedAt
      lastSeen = snap.finishedAt
    }
  }
  return {
    name: asset.name,
    target: asset.target,
    address,
    port: Number(port.port),
    protocol: String(port.protocol ?? ''),
    httpStatus: Number(port.httpStatus) || 0,
    httpServer: String(port.httpServer ?? ''),
    tlsSubject: String(port.tlsSubject ?? ''),
    tlsValidTo: String(port.tlsValidTo ?? ''),
    tlsDaysLeft: Number(port.tlsDaysLeft) || 0,
    banner: String(port.banner ?? ''),
    status: '开放',
    firstSeen,
    lastSeen,
  }
}

function buildInventoryRows(plan, snapshots) {
  const latest = snapshots.length > 0 ? snapshots[snapshots.length - 1] : null
  const rows = []
  if (!latest) {
    for (const asset of plan.assets) {
      rows.push(inventoryRow(asset, asset.address || asset.target, null, '未扫描', snapshots))
    }
  } else {
    for (const asset of plan.assets) {
      const matches = latest.results.filter((item) =>
        asset.address ? item.address === asset.address : item.target === asset.target,
      )
      if (matches.length === 0) {
        rows.push(inventoryRow(asset, asset.address || asset.target, null, '未包含在最近一次扫描结果中', snapshots))
        continue
      }
      for (const item of matches) {
        const ports = Array.isArray(item.ports) ? [...item.ports].sort((a, b) => a.port - b.port) : []
        if (ports.length === 0) {
          rows.push(inventoryRow(asset, item.address, null, '无开放端口', snapshots))
          continue
        }
        for (const port of ports) rows.push(inventoryRow(asset, item.address, port, '开放', snapshots))
      }
    }
  }
  // 公网未授权未扫描的目标也纳入台账，避免台账“看起来全覆盖”而漏掉范围缺口
  for (const gap of Array.isArray(plan.scopeGaps) ? plan.scopeGaps : []) {
    rows.push(
      inventoryRow(
        { name: gap.name, target: gap.target, address: gap.address },
        gap.address,
        null,
        '未扫描（公网未授权）',
        snapshots,
      ),
    )
  }
  return rows
}

function buildInventoryCsv(rows) {
  const lines = [INVENTORY_COLUMNS.map(([, label]) => csvCell(label)).join(',')]
  for (const row of rows) {
    const cells = INVENTORY_COLUMNS.map(([key]) => {
      const value = row[key]
      if (value === 0 && (key === 'port' || key === 'httpStatus' || key === 'tlsDaysLeft')) return ''
      return csvCell(value)
    })
    lines.push(cells.join(','))
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`
}

function buildInventoryMarkdown(meta, rows) {
  const lines = []
  lines.push('# 资产清单', '')
  lines.push(`- 生成时间：${meta.generatedAt}`)
  lines.push(`- 授权范围：${meta.scope}`)
  lines.push(`- 授权人/授权部门：${meta.authorizedBy}`)
  lines.push(`- 授权编号：${meta.authorizationRef}`)
  lines.push(`- 授权有效期：${meta.validFrom} ~ ${meta.validUntil}`)
  lines.push(`- 最近一次巡检：${meta.lastScanAt || '尚未扫描'}`)
  lines.push('')
  if (rows.length === 0) {
    lines.push('清单为空。', '')
    return lines.join('\n')
  }
  const labelOf = Object.fromEntries(INVENTORY_COLUMNS)
  lines.push(`| ${INVENTORY_MARKDOWN_KEYS.map((key) => labelOf[key]).join(' | ')} |`)
  lines.push(`| ${INVENTORY_MARKDOWN_KEYS.map(() => '---').join(' | ')} |`)
  for (const row of rows) {
    const cells = INVENTORY_MARKDOWN_KEYS.map((key) => {
      const value = row[key]
      if (key === 'address') return value ? `\`${value}\`` : '—'
      if (value === 0 && (key === 'port' || key === 'httpStatus')) return '—'
      return mdCell(value === '' ? '—' : value, 60)
    })
    lines.push(`| ${cells.join(' | ')} |`)
  }
  lines.push('')
  lines.push('- 本清单来自本地授权清单与历史巡检快照，导出过程不发起任何网络请求。')
  lines.push('- “未扫描”表示尚无巡检记录；“无开放端口”表示最近一次巡检时该目标的登记端口均未开放。')
  lines.push('')
  return lines.join('\n')
}

export const assetInventoryTool = {
  name: 'asset_inventory',
  description:
    '从授权范围清单及本地巡检历史快照导出资产清单（CSV / JSON / Markdown）：包含资产名称、目标、地址、开放端口、协议、HTTP 状态、服务指纹、TLS 证书到期、状态、首次/最近发现时间。只读取本地授权清单与历史快照并写一个导出文件，不发起任何网络请求、不扫描目标。当用户要求导出资产清单、导出开放端口列表、整理资产台账或把盘点结果交给表格时调用。',
  parameters: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: '授权范围清单 JSON 文件路径（与 asset_scan 使用的相同）',
      },
      output: {
        type: 'string',
        description: '可选。导出文件路径（.csv / .json / .md）；省略时在授权清单同目录生成 asset-inventory-时间戳.<格式>',
      },
      format: {
        type: 'string',
        description: '可选。导出格式：csv（默认）、json 或 md；指定 output 时默认按扩展名推断',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        outputPath: { type: 'string' },
        format: { type: 'string' },
        scope: { type: 'string' },
        authorizedBy: { type: 'string' },
        authorizationRef: { type: 'string' },
        validFrom: { type: 'string' },
        validUntil: { type: 'string' },
        expired: { type: 'boolean' },
        scanned: { type: 'boolean' },
        lastScanAt: { type: 'string' },
        rowCount: { type: 'number' },
        openPorts: { type: 'number' },
        warnings: { type: 'array', items: { type: 'string' } },
        rows: { type: 'array', items: INVENTORY_ROW_SCHEMA },
      },
      required: [
        'text',
        'outputPath',
        'format',
        'scope',
        'authorizedBy',
        'authorizationRef',
        'validFrom',
        'validUntil',
        'expired',
        'scanned',
        'lastScanAt',
        'rowCount',
        'openPorts',
        'warnings',
        'rows',
      ],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'asset-inventory',
      format: value.format,
      rowCount: value.rowCount,
      openPorts: value.openPorts,
    }),
  },
  async execute(args) {
    const rawPath = String(args?.path ?? '').trim()
    if (!rawPath) throw new Error('asset_inventory 需要 path 参数（授权范围清单 JSON 的路径）')
    const scopePath = resolve(rawPath)
    let raw
    try {
      raw = await readFile(scopePath, 'utf8')
    } catch (error) {
      throw new Error(`读取授权范围文件失败：${scopePath}（${error?.code ?? error?.message ?? error}）`)
    }
    let data
    try {
      data = JSON.parse(raw)
    } catch (error) {
      throw new Error(`授权范围文件不是合法 JSON：${error?.message ?? error}`)
    }
    // 只读导出不受授权是否过期影响（便于归档历史结果），但会标记并在提示中提醒
    const plan = parseScopeData(data, new Date(), { skipTimeCheck: true })
    const expired = new Date().toISOString().slice(0, 10) > plan.validUntil
    const snapshots = await readAssetHistory(assetHistoryFile(scopePath))
    const latest = snapshots.length > 0 ? snapshots[snapshots.length - 1] : null
    const rows = buildInventoryRows(plan, snapshots)
    const openPorts = rows.filter((row) => row.port > 0).length
    const outputRaw = String(args?.output ?? '').trim()
    const formatRaw = String(args?.format ?? '').trim().toLowerCase()
    const extRaw = outputRaw.toLowerCase().match(/\.(csv|json|md|markdown)$/)?.[1] ?? ''
    let format = formatRaw || extRaw || 'csv'
    if (format === 'markdown') format = 'md'
    if (!['csv', 'json', 'md'].includes(format)) {
      throw new Error('format 仅支持 csv、json、md')
    }
    const outputPath = outputRaw
      ? resolve(outputRaw)
      : join(dirname(scopePath), `asset-inventory-${stampOf()}.${format}`)
    const meta = {
      generatedAt: new Date().toISOString(),
      scope: plan.scope,
      authorizedBy: plan.authorizedBy,
      authorizationRef: plan.authorizationRef,
      validFrom: plan.validFrom,
      validUntil: plan.validUntil,
      lastScanAt: latest?.finishedAt ?? '',
    }
    let content
    if (format === 'csv') content = buildInventoryCsv(rows)
    else if (format === 'json') content = `${JSON.stringify({ ...meta, rows }, null, 2)}\n`
    else content = buildInventoryMarkdown(meta, rows)
    try {
      await mkdir(dirname(outputPath), { recursive: true })
      await writeFile(outputPath, content, 'utf8')
    } catch (error) {
      throw new Error(`写入资产清单失败：${outputPath}（${error?.code ?? error?.message ?? error}）`)
    }
    const warnings = []
    if (expired) {
      warnings.push(`授权范围已于 ${plan.validUntil} 过期，本清单仅为历史巡检结果导出，继续扫描前请更新授权`)
    }
    if (!latest) warnings.push('尚无巡检历史快照，清单仅包含登记的资产与端口，未包含开放状态')
    const gapCount = Array.isArray(plan.scopeGaps) ? plan.scopeGaps.length : 0
    if (gapCount > 0) {
      warnings.push(
        `授权清单存在 ${gapCount} 个范围缺口（公网地址未授权、未扫描），已在清单中标记为“未扫描（公网未授权）”；确认授权后设置 allowPublic=true 并重新巡检`,
      )
    }
    const text =
      `已导出资产清单：${outputPath}（${format} 格式，${rows.length} 行，${openPorts} 个开放端口；` +
      `${latest ? `基于最近一次巡检 ${latest.finishedAt}` : '尚无巡检快照，仅含登记资产'}，未发送任何网络请求）。` +
      (warnings.length > 0 ? `注意：${warnings.join('；')}。` : '')
    return {
      text,
      outputPath,
      format,
      scope: plan.scope,
      authorizedBy: plan.authorizedBy,
      authorizationRef: plan.authorizationRef,
      validFrom: plan.validFrom,
      validUntil: plan.validUntil,
      expired,
      scanned: Boolean(latest),
      lastScanAt: latest?.finishedAt ?? '',
      rowCount: rows.length,
      openPorts,
      warnings,
      rows,
    }
  },
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 */
export const assetDashboardTool = {
  name: 'asset_dashboard',
  description:
    '从授权范围清单与本地巡检历史快照生成单文件离线趋势看板（HTML，内联 SVG 图表，无任何外部资源）：开放端口走势、风险等级堆叠趋势（紧急/高/中/低）、快照时间线（新增/关闭/变化、EOL、范围缺口、公网目标）、最近变化、端口生命周期（首次/最近发现、持续开放/最近新增/最近关闭、指纹变化）。只读取本地文件并写一个 .html，不发起任何网络请求；需要至少一次巡检快照（先运行 asset_scan 或 scripts/asset-watch.mjs）。当用户要求查看巡检趋势、安全态势看板、多轮对比或端口生命周期时调用。',
  parameters: {
    type: 'object',
    properties: {
      path: {
        type: 'string',
        description: '授权范围清单 JSON 文件路径（与 asset_scan 使用的相同）',
      },
      output: {
        type: 'string',
        description:
          '可选。趋势看板 HTML 输出路径（需以 .html 或 .htm 结尾）；省略时写到授权清单同目录 <清单名>-dashboard.html',
      },
    },
    required: ['path'],
    additionalProperties: false,
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        text: { type: 'string' },
        outputPath: { type: 'string' },
        scope: { type: 'string' },
        authorizedBy: { type: 'string' },
        authorizationRef: { type: 'string' },
        validFrom: { type: 'string' },
        validUntil: { type: 'string' },
        expired: { type: 'boolean' },
        snapshotCount: { type: 'number' },
        firstScanAt: { type: 'string' },
        lastScanAt: { type: 'string' },
        openPorts: { type: 'number' },
        riskCounts: ASSET_RISK_COUNTS_SCHEMA,
        eolIssues: { type: 'number' },
        scopeGaps: { type: 'number' },
        historyPath: { type: 'string' },
      },
      required: [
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
      ],
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
    presentationMeta: (_args, value) => ({
      kind: 'asset-dashboard',
      snapshotCount: value.snapshotCount,
      openPorts: value.openPorts,
      scopeGaps: value.scopeGaps,
    }),
  },
  async execute(args) {
    const rawPath = String(args?.path ?? '').trim()
    if (!rawPath) throw new Error('asset_dashboard 需要 path 参数（授权范围清单 JSON 的路径）')
    const scopePath = resolve(rawPath)
    let raw
    try {
      raw = await readFile(scopePath, 'utf8')
    } catch (error) {
      throw new Error(`读取授权范围文件失败：${scopePath}（${error?.code ?? error?.message ?? error}）`)
    }
    let data
    try {
      data = JSON.parse(raw)
    } catch (error) {
      throw new Error(`授权范围文件不是合法 JSON：${error?.message ?? error}`)
    }
    const plan = parseScopeData(data, new Date(), { skipTimeCheck: true })
    const expired = new Date().toISOString().slice(0, 10) > plan.validUntil
    const historyPath = assetHistoryFile(scopePath)
    const snapshots = await readAssetHistory(historyPath)
    if (snapshots.length === 0) {
      throw new Error(
        `尚无巡检历史快照：${historyPath}（请先执行一次 asset_scan 或 scripts/asset-watch.mjs 完成巡检，再生成趋势看板）`,
      )
    }
    const outputRaw = String(args?.output ?? '').trim()
    let outputPath
    if (outputRaw) {
      outputPath = resolve(outputRaw)
      if (!/\.(html|htm)$/i.test(outputPath)) throw new Error('趋势看板输出路径需要以 .html 或 .htm 结尾')
    } else {
      outputPath = assetDashboardFile(scopePath)
    }
    const generatedAt = new Date().toISOString()
    const meta = {
      scope: plan.scope,
      authorizedBy: plan.authorizedBy,
      authorizationRef: plan.authorizationRef,
      validFrom: plan.validFrom,
      validUntil: plan.validUntil,
      expired,
      generatedAt,
      historyPath,
    }
    let html
    try {
      html = buildAssetDashboard(meta, snapshots)
      await mkdir(dirname(outputPath), { recursive: true })
      await writeFile(outputPath, html, 'utf8')
    } catch (error) {
      throw new Error(`写入趋势看板失败：${outputPath}（${error?.code ?? error?.message ?? error}）`)
    }
    const latest = normalizeSnapshotSummary(snapshots[snapshots.length - 1]).summary
    const firstScanAt = String(snapshots[0]?.finishedAt ?? '')
    const lastScanAt = String(snapshots[snapshots.length - 1]?.finishedAt ?? '')
    const text =
      `已生成资产巡检趋势看板：${outputPath}（${snapshots.length} 次快照，${firstScanAt} ~ ${lastScanAt}；` +
      `当前开放端口 ${latest.openPorts} 个，风险 紧急 ${latest.risks.critical} / 高 ${latest.risks.high} / 中 ${latest.risks.medium} / 低 ${latest.risks.low}，` +
      `EOL 问题 ${latest.eolIssues} 个，范围缺口 ${latest.scopeGaps} 个；未发送任何网络请求）。` +
      (expired ? `注意：授权范围已于 ${plan.validUntil} 过期，本看板仅为历史巡检结果汇总。` : '')
    return {
      text,
      outputPath,
      scope: plan.scope,
      authorizedBy: plan.authorizedBy,
      authorizationRef: plan.authorizationRef,
      validFrom: plan.validFrom,
      validUntil: plan.validUntil,
      expired,
      snapshotCount: snapshots.length,
      firstScanAt,
      lastScanAt,
      openPorts: latest.openPorts,
      riskCounts: { ...latest.risks },
      eolIssues: latest.eolIssues,
      scopeGaps: latest.scopeGaps,
      historyPath,
    }
  },
}

export function apply(ctx) {
  ctx.tools.register(vulnLookupTool)
  ctx.tools.register(vulnScanManifestTool)
  ctx.tools.register(vulnReportTool)
  ctx.tools.register(vulnFixTool)
  ctx.tools.register(assetScanTool)
  ctx.tools.register(assetInventoryTool)
  ctx.tools.register(assetDashboardTool)
}
