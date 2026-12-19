#!/usr/bin/env node
/**
 * vuln-hunter 独立命令行入口（不依赖 dsh 宿主，零 npm 依赖）。
 *
 * 用法见 `node bin/vuln-hunter.mjs --help`。
 * 退出码：0 成功 / 门禁通过；1 执行失败或参数错误；2 门禁未通过（仅 --fail-on 触发）。
 */

import { createHash } from 'node:crypto'
import { existsSync, statSync } from 'node:fs'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  assetDashboardTool,
  assetInventoryTool,
  buildMarkdown,
  parseScopeData,
  runScan,
  vulnFixTool,
  vulnLookupTool,
  vulnScanManifestTool,
} from '../index.js'

const SELF_PATH = fileURLToPath(import.meta.url)
const PLUGIN_ROOT = resolve(dirname(SELF_PATH), '..')
const SELFTEST_PATH = join(PLUGIN_ROOT, 'scripts', 'selftest.mjs')
const REPO_URL = 'https://github.com/eba-boop/dsh-plugin-vuln-hunter'

const VERSION = JSON.parse(await readFile(join(PLUGIN_ROOT, 'package.json'), 'utf8')).version

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MODERATE: 2, LOW: 1, UNKNOWN: 0 }
const GATE_THRESHOLDS = { low: 1, medium: 2, moderate: 2, high: 3, critical: 4 }
const IGNORE_FILE_NAME = '.vuln-hunter-ignore.json'

class UsageError extends Error {}

// ---------- 参数解析 ----------

function parseOptions(argv, spec) {
  const positional = []
  const opts = {}
  const valueFlags = new Set(spec.value ?? [])
  const boolFlags = new Set(spec.bool ?? [])
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--') {
      positional.push(...argv.slice(i + 1))
      break
    }
    if (arg === '-h') {
      opts.help = true
      continue
    }
    if (arg === '-v' && boolFlags.has('version')) {
      opts.version = true
      continue
    }
    if (!arg.startsWith('--')) {
      positional.push(arg)
      continue
    }
    let key = arg.slice(2)
    let inlineValue
    const eq = key.indexOf('=')
    if (eq >= 0) {
      inlineValue = key.slice(eq + 1)
      key = key.slice(0, eq)
    }
    if (boolFlags.has(key)) {
      if (inlineValue !== undefined) throw new UsageError(`参数 --${key} 不接受值`)
      opts[key] = true
      continue
    }
    if (valueFlags.has(key)) {
      let value = inlineValue
      if (value === undefined) {
        value = argv[i + 1]
        if (value === undefined || value.startsWith('--')) throw new UsageError(`参数 --${key} 需要一个值`)
        i += 1
      }
      opts[key] = value
      continue
    }
    throw new UsageError(`未知参数：${arg}`)
  }
  return { positional, opts }
}

// ---------- 忽略清单 ----------

function todayStamp() {
  const d = new Date()
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

function stampOf(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0')
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
}

async function loadIgnore(explicitPath, noIgnore, manifestAbs) {
  const empty = { path: '', entries: [], active: [], expired: [] }
  if (noIgnore) return empty
  let filePath = ''
  if (explicitPath) {
    filePath = resolve(explicitPath)
    if (!existsSync(filePath)) throw new UsageError(`忽略清单不存在：${filePath}`)
  } else {
    const candidate = join(dirname(manifestAbs), IGNORE_FILE_NAME)
    if (!existsSync(candidate)) return empty
    filePath = candidate
  }
  let parsed
  try {
    parsed = JSON.parse(await readFile(filePath, 'utf8'))
  } catch (error) {
    throw new UsageError(`解析忽略清单失败：${filePath}（${error?.message ?? error}）`)
  }
  const rawList = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.ignore) ? parsed.ignore : null
  if (!rawList) throw new UsageError(`忽略清单格式不正确：${filePath}（应为数组，或 { "ignore": [...] }）`)
  const entries = []
  const seen = new Set()
  for (const raw of rawList) {
    const item = typeof raw === 'string' ? { id: raw } : raw
    const id = String(item?.id ?? '').trim()
    if (!id) throw new UsageError(`忽略清单存在缺少 id 的条目：${filePath}`)
    const key = id.toUpperCase()
    if (seen.has(key)) continue
    seen.add(key)
    const expires = String(item?.expires ?? '').trim()
    if (expires && !/^\d{4}-\d{2}-\d{2}$/.test(expires)) {
      throw new UsageError(`忽略条目 ${id} 的 expires 需要是 YYYY-MM-DD 格式：${filePath}`)
    }
    entries.push({ id, reason: String(item?.reason ?? '').trim(), expires })
  }
  const today = todayStamp()
  const active = []
  const expired = []
  for (const entry of entries) {
    if (entry.expires && entry.expires < today) expired.push(entry)
    else active.push(entry)
  }
  return { path: filePath, entries, active, expired }
}

function resolveManifestTarget(target) {
  const abs = resolve(target)
  let isDir = false
  try {
    isDir = statSync(abs).isDirectory()
  } catch {
    throw new UsageError(`清单文件不存在：${abs}`)
  }
  if (!isDir) return abs
  for (const name of [
    'package-lock.json',
    'pnpm-lock.yaml',
    'yarn.lock',
    'npm-shrinkwrap.json',
    'package.json',
    'Cargo.lock',
    'go.mod',
    'requirements.txt',
  ]) {
    const candidate = join(abs, name)
    if (existsSync(candidate) && statSync(candidate).isFile()) return candidate
  }
  throw new UsageError(
    `目录中没有找到受支持的依赖清单（package-lock.json / pnpm-lock.yaml / yarn.lock / npm-shrinkwrap.json / package.json / Cargo.lock / go.mod / requirements.txt）：${abs}`,
  )
}

function applyIgnore(scan, ignore) {
  const suppressed = []
  if (ignore.active.length === 0) return { scan, suppressed }
  const byId = new Map(ignore.active.map((entry) => [entry.id.toUpperCase(), entry]))
  const vulnerable = []
  for (const item of scan.vulnerable) {
    const kept = []
    for (const vuln of item.vulns) {
      const tokens = [vuln.id, ...(vuln.aliases ?? []), ...(vuln.cves ?? [])]
      let hit = null
      for (const token of tokens) {
        hit = byId.get(String(token ?? '').trim().toUpperCase())
        if (hit) break
      }
      if (hit) {
        suppressed.push({
          package: item.package,
          version: item.version,
          ecosystem: item.ecosystem,
          id: vuln.id,
          cves: vuln.cves,
          severity: vuln.severity,
          inKev: vuln.inKev,
          reason: hit.reason,
          expires: hit.expires,
        })
      } else {
        kept.push(vuln)
      }
    }
    if (kept.length === 0) continue
    const severity = kept.reduce(
      (top, vuln) => (SEVERITY_RANK[vuln.severity] > SEVERITY_RANK[top] ? vuln.severity : top),
      'UNKNOWN',
    )
    vulnerable.push({ ...item, vulns: kept, severity })
  }
  return { scan: { ...scan, vulnerable }, suppressed }
}

// ---------- 门禁 ----------

function normalizeGate(value) {
  const raw = String(value ?? '').trim().toLowerCase()
  if (raw === 'kev' || raw === 'any' || raw === 'none' || raw in GATE_THRESHOLDS) return raw
  throw new UsageError('--fail-on 只支持：kev、any、low、medium、high、critical')
}

function matchesGate(vuln, failOn) {
  if (!failOn || failOn === 'none') return false
  if (failOn === 'kev') return vuln.inKev === true
  if (failOn === 'any') return true
  return (SEVERITY_RANK[String(vuln.severity ?? 'UNKNOWN').toUpperCase()] ?? 0) >= GATE_THRESHOLDS[failOn]
}

function evaluateGate(scan, failOn) {
  if (!failOn || failOn === 'none') return null
  const matched = []
  for (const item of scan.vulnerable) {
    for (const vuln of item.vulns) {
      if (matchesGate(vuln, failOn)) {
        matched.push({
          package: item.package,
          version: item.version,
          id: vuln.id,
          severity: vuln.severity,
          inKev: vuln.inKev,
          epss: vuln.epss,
          cves: vuln.cves,
          fixed: vuln.fixed,
        })
      }
    }
  }
  return { failOn, passed: matched.length === 0, matched }
}

function describeGate(gate) {
  const label = gate.failOn === 'kev' ? 'KEV 已利用漏洞' : gate.failOn === 'any' ? '任意漏洞' : `>= ${gate.failOn.toUpperCase()}`
  if (gate.passed) return `门禁（--fail-on ${gate.failOn}）：通过（未命中 ${label}）`
  const preview = gate.matched
    .slice(0, 5)
    .map((m) => `${m.package}@${m.version} ${m.id}(${m.severity}${m.inKev ? ', KEV' : ''})`)
    .join('；')
  return `门禁（--fail-on ${gate.failOn}）：未通过，命中 ${gate.matched.length} 条 ${label}：${preview}${gate.matched.length > 5 ? ' 等' : ''}`
}

// ---------- 输出格式 ----------

function mdEscape(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\s+/g, ' ')
    .trim()
}

function insertIgnoredSection(markdown, ignore, suppressed) {
  if (suppressed.length === 0 && ignore.expired.length === 0) return markdown
  const lines = []
  lines.push('## 已忽略的漏洞（忽略清单）', '')
  if (ignore.path) lines.push(`> 忽略清单：\`${ignore.path}\`。以下漏洞被忽略清单抑制，不计入门禁；到达到期日后自动恢复告警。`, '')
  if (suppressed.length > 0) {
    lines.push('| 依赖 | 漏洞编号 | 严重度 | KEV | 忽略原因 | 忽略到期 |')
    lines.push('| --- | --- | --- | --- | --- | --- |')
    for (const item of suppressed) {
      lines.push(
        `| \`${mdEscape(item.package)}@${mdEscape(item.version)}\` | ${mdEscape(item.id)} | ${item.severity} | ${
          item.inKev ? '是' : '否'
        } | ${mdEscape(item.reason || '—')} | ${item.expires || '长期'} |`,
      )
    }
    lines.push('')
  }
  if (ignore.expired.length > 0) {
    lines.push(`- 已过期并恢复生效的忽略条目：${ignore.expired.map((e) => `${e.id}（到期 ${e.expires}）`).join('、')}`)
    lines.push('')
  }
  const marker = '## 说明与边界'
  const index = markdown.indexOf(marker)
  if (index < 0) return `${markdown}\n${lines.join('\n')}\n`
  return `${markdown.slice(0, index)}${lines.join('\n')}\n${markdown.slice(index)}`
}

function sarifUri(manifestAbs) {
  const rel = relative(process.cwd(), manifestAbs)
  const chosen = rel && !rel.startsWith('..') && !isAbsolute(rel) ? rel : manifestAbs
  return chosen.split(sep).join('/')
}

function sarifLevel(vuln) {
  if (vuln.inKev || vuln.severity === 'CRITICAL' || vuln.severity === 'HIGH') return 'error'
  if (vuln.severity === 'MODERATE') return 'warning'
  return 'note'
}

function sarifSecuritySeverity(severity) {
  switch (severity) {
    case 'CRITICAL':
      return '9.0'
    case 'HIGH':
      return '8.0'
    case 'MODERATE':
      return '5.5'
    case 'LOW':
      return '2.0'
    default:
      return '0.0'
  }
}

function buildSarif(manifestAbs, vulnerable) {
  const rules = new Map()
  const results = []
  const uri = sarifUri(manifestAbs)
  for (const item of vulnerable) {
    for (const vuln of item.vulns) {
      if (!rules.has(vuln.id)) {
        rules.set(vuln.id, {
          id: vuln.id,
          name: vuln.id.replace(/[^A-Za-z0-9]+/g, '_'),
          shortDescription: { text: String(vuln.summary || vuln.id).slice(0, 200) },
          fullDescription: { text: vuln.summary || vuln.id },
          helpUri: `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
          defaultConfiguration: { level: sarifLevel(vuln) },
          properties: {
            tags: ['security', 'vulnerability', ...(vuln.inKev ? ['kev'] : [])],
            'security-severity': sarifSecuritySeverity(vuln.severity),
            ...(vuln.cves.length > 0 ? { cves: vuln.cves } : {}),
          },
        })
      }
      const fixedText = vuln.fixed.length > 0 ? `，修复版本 ${vuln.fixed.slice(0, 3).join(' / ')}` : '，暂无修复版本'
      results.push({
        ruleId: vuln.id,
        ruleIndex: [...rules.keys()].indexOf(vuln.id),
        level: sarifLevel(vuln),
        message: {
          text: `${item.package}@${item.version} 存在 ${vuln.id}（${vuln.severity}${vuln.inKev ? '，CISA KEV 已被利用' : ''}${fixedText}）：${vuln.summary}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine: 1 },
            },
          },
        ],
        partialFingerprints: {
          'vulnHunter/v1': createHash('sha256').update(`${item.package}@${item.version}|${vuln.id}`).digest('hex').slice(0, 32),
        },
        properties: {
          package: item.package,
          version: item.version,
          ecosystem: item.ecosystem,
          severity: vuln.severity,
          cves: vuln.cves,
          epss: vuln.epss,
          inKev: vuln.inKev,
          fixed: vuln.fixed,
        },
      })
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'vuln-hunter',
            version: VERSION,
            informationUri: REPO_URL,
            semanticVersion: VERSION,
            rules: [...rules.values()],
          },
        },
        results,
      },
    ],
  }
}

async function writeOutput(filePath, content) {
  await mkdir(dirname(filePath), { recursive: true })
  await writeFile(filePath, content, 'utf8')
}

// ---------- 命令实现 ----------

async function cmdScan(rest, { reportMode }) {
  const { positional, opts } = parseOptions(rest, {
    value: ['format', 'output', 'fail-on', 'ignore'],
    bool: ['no-ignore', 'help'],
  })
  if (opts.help) {
    showHelp(reportMode ? 'report' : 'scan')
    return 0
  }
  const target = positional[0]
  if (!target) throw new UsageError('缺少依赖清单路径（例如 package.json 或 package-lock.json）')
  if (positional.length > 1) throw new UsageError(`多余的参数：${positional.slice(1).join(' ')}`)

  let format = String(opts.format ?? (reportMode ? 'md' : 'text')).toLowerCase()
  if (format === 'markdown') format = 'md'
  if (!['text', 'json', 'md', 'sarif'].includes(format)) {
    throw new UsageError('--format 只支持：text、json、md、sarif')
  }
  const failOn = opts['fail-on'] === undefined ? '' : normalizeGate(opts['fail-on'])
  if (opts['fail-on'] !== undefined && failOn === 'none') {
    // 明确传 none 等同于不做门禁
  }

  const manifestAbs = resolveManifestTarget(target)
  const effectiveTarget = manifestAbs
  const outputPath = opts.output ? resolve(opts.output) : ''
  if (reportMode) {
    if (opts.format && format !== 'md') {
      throw new UsageError('report 命令只生成 Markdown；需要 sarif/json 请用 scan --format')
    }
    format = 'md'
  }
  if (format === 'md' && outputPath && !/\.(md|markdown)$/i.test(outputPath)) {
    throw new UsageError('Markdown 输出路径需要以 .md 结尾')
  }

  const ignore = await loadIgnore(opts.ignore, opts['no-ignore'] === true, manifestAbs)
  for (const entry of ignore.expired) {
    console.error(`忽略条目已过期（已恢复生效）：${entry.id}（到期 ${entry.expires}）`)
  }

  let exitCode = 0
  const gateNote = (gate) => {
    if (!gate) return ''
    console.error(describeGate(gate))
    if (!gate.passed) exitCode = 2
    return describeGate(gate)
  }

  if (format === 'md') {
    const raw = await runScan(effectiveTarget)
    const { scan, suppressed } = applyIgnore(raw, ignore)
    const gate = evaluateGate(scan, failOn)
    let markdown = insertIgnoredSection(buildMarkdown(scan), ignore, suppressed)
    if (gate) markdown = `${markdown.trimEnd()}\n\n> ${describeGate(gate)}\n`
    const destination = outputPath || (reportMode ? join(dirname(manifestAbs), `vuln-report-${stampOf()}.md`) : '')
    gateNote(gate)
    if (destination) {
      await writeOutput(destination, markdown)
      console.log(`报告已写入：${destination}`)
    } else {
      process.stdout.write(markdown.endsWith('\n') ? markdown : `${markdown}\n`)
    }
    return exitCode
  }

  // text / json / sarif 使用工具输出（一次查询）
  const raw = await vulnScanManifestTool.execute({ path: effectiveTarget })
  const { scan, suppressed } = applyIgnore(raw, ignore)
  const gate = evaluateGate(scan, failOn)

  if (format === 'json') {
    const payload = {
      tool: 'vuln-hunter',
      version: VERSION,
      manifest: manifestAbs,
      kind: scan.kind,
      meta: scan.meta,
      scanned: scan.scanned,
      skipped: scan.skipped,
      failed: scan.failed,
      ignoreFile: ignore.path,
      ignored: suppressed,
      expiredIgnores: ignore.expired,
      gate,
      vulnerable: scan.vulnerable,
    }
    gateNote(gate)
    const content = `${JSON.stringify(payload, null, 2)}\n`
    if (outputPath) {
      await writeOutput(outputPath, content)
      console.log(`结果已写入：${outputPath}`)
    } else {
      process.stdout.write(content)
    }
    return exitCode
  }

  if (format === 'sarif') {
    const sarif = buildSarif(manifestAbs, scan.vulnerable)
    gateNote(gate)
    const content = `${JSON.stringify(sarif, null, 2)}\n`
    if (outputPath) {
      await writeOutput(outputPath, content)
      console.log(`SARIF 已写入：${outputPath}（${sarif.runs[0].results.length} 条结果）`)
    } else {
      process.stdout.write(content)
    }
    return exitCode
  }

  // text
  const lines = [raw.text]
  if (suppressed.length > 0) {
    const ids = suppressed.map((item) => `${item.package}@${item.version} ${item.id}`)
    lines.push(
      `已按忽略清单忽略 ${suppressed.length} 条漏洞（${ids.slice(0, 5).join('；')}${ids.length > 5 ? ' 等' : ''}）。`,
    )
  }
  if (gate) lines.push(`${describeGate(gate)}。`)
  gateNote(gate)
  const text = `${lines.join('\n')}\n`
  if (outputPath) {
    await writeOutput(outputPath, text)
    console.log(`结果已写入：${outputPath}`)
  } else {
    process.stdout.write(text)
  }
  return exitCode
}

async function cmdLookup(rest) {
  const { positional, opts } = parseOptions(rest, { value: ['format'], bool: ['help'] })
  if (opts.help) {
    showHelp('lookup')
    return 0
  }
  const [ecosystem, pkg, version] = positional
  if (!ecosystem || !pkg || !version) {
    throw new UsageError('用法：vuln-hunter lookup <ecosystem> <package> <version>（例如 npm lodash 4.17.20）')
  }
  if (positional.length > 3) throw new UsageError(`多余的参数：${positional.slice(3).join(' ')}`)
  const format = String(opts.format ?? 'text').toLowerCase()
  if (!['text', 'json'].includes(format)) throw new UsageError('--format 只支持：text、json')
  const result = await vulnLookupTool.execute({ ecosystem, package: pkg, version })
  if (format === 'json') {
    const { text: _text, ...restValue } = result
    process.stdout.write(`${JSON.stringify({ tool: 'vuln-hunter', version: VERSION, ...restValue }, null, 2)}\n`)
  } else {
    process.stdout.write(`${result.text}\n`)
  }
  return 0
}

async function cmdFix(rest) {
  const { positional, opts } = parseOptions(rest, { value: [], bool: ['apply', 'install', 'json', 'help'] })
  if (opts.help) {
    showHelp('fix')
    return 0
  }
  const target = positional[0]
  if (!target) throw new UsageError('缺少依赖清单路径（package.json 或 requirements*.txt）')
  if (positional.length > 1) throw new UsageError(`多余的参数：${positional.slice(1).join(' ')}`)
  const result = await vulnFixTool.execute({
    path: target,
    apply: opts.apply === true,
    install: opts.install === true,
  })
  if (opts.json) {
    const { text: _text, ...restValue } = result
    process.stdout.write(`${JSON.stringify({ tool: 'vuln-hunter', version: VERSION, ...restValue }, null, 2)}\n`)
  } else {
    process.stdout.write(`${result.text}\n`)
  }
  return 0
}

async function cmdInventory(rest) {
  const { positional, opts } = parseOptions(rest, { value: ['format', 'output'], bool: ['json', 'help'] })
  if (opts.help) {
    showHelp('inventory')
    return 0
  }
  const target = positional[0]
  if (!target) throw new UsageError('缺少授权范围清单 JSON 路径（与 asset_scan 使用的相同）')
  if (positional.length > 1) throw new UsageError(`多余的参数：${positional.slice(1).join(' ')}`)
  const args = { path: target }
  const format = opts.format ? String(opts.format).toLowerCase() : opts.json ? 'json' : ''
  if (format) {
    if (!['csv', 'json', 'md'].includes(format)) throw new UsageError('--format 只支持：csv、json、md')
    args.format = format
  }
  if (opts.output) args.output = opts.output
  const result = await assetInventoryTool.execute(args)
  if (opts.json) {
    const { text: _text, ...restValue } = result
    process.stdout.write(`${JSON.stringify({ tool: 'vuln-hunter', version: VERSION, ...restValue }, null, 2)}\n`)
  } else {
    process.stdout.write(`${result.text}\n`)
  }
  return 0
}

async function cmdScope(rest) {
  const { positional, opts } = parseOptions(rest, { value: [], bool: ['json', 'help'] })
  if (opts.help) {
    showHelp('scope')
    return 0
  }
  const target = positional[0]
  if (!target) throw new UsageError('缺少授权范围清单 JSON 路径（与 asset_scan 使用的相同）')
  if (positional.length > 1) throw new UsageError(`多余的参数：${positional.slice(1).join(' ')}`)
  const scopeAbs = resolve(target)
  let raw
  try {
    raw = await readFile(scopeAbs, 'utf8')
  } catch (error) {
    throw new UsageError(`读取授权范围文件失败：${scopeAbs}（${error?.code ?? error?.message ?? error}）`)
  }
  let data
  try {
    data = JSON.parse(raw)
  } catch (error) {
    throw new UsageError(`授权范围文件不是合法 JSON：${error?.message ?? error}`)
  }
  const today = todayStamp()
  const plan = parseScopeData(data, new Date(), { skipTimeCheck: true })
  const expired = today > plan.validUntil
  const notYetValid = today < plan.validFrom
  const assets = plan.assets.map((asset) => ({
    name: asset.name,
    target: asset.target,
    address: asset.address,
    kind: asset.kind,
    isPublic: asset.isPublic === true,
    allowPublic: asset.allowPublic === true,
    ports: asset.ports,
  }))
  if (opts.json) {
    const payload = {
      tool: 'vuln-hunter',
      version: VERSION,
      scope: plan.scope,
      authorizedBy: plan.authorizedBy,
      authorizationRef: plan.authorizationRef,
      validFrom: plan.validFrom,
      validUntil: plan.validUntil,
      expired,
      notYetValid,
      plannedHosts: plan.plannedHosts,
      plannedChecks: plan.plannedChecks,
      assets,
      scopeGaps: plan.scopeGaps,
      warnings: plan.warnings,
    }
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`)
    return 0
  }
  const lines = ['授权范围检查（本地计算，未发送任何网络请求）：']
  lines.push(`- 范围：${plan.scope}`)
  lines.push(`- 授权人/授权部门：${plan.authorizedBy}`)
  lines.push(`- 授权编号：${plan.authorizationRef}`)
  lines.push(
    `- 授权有效期：${plan.validFrom} ~ ${plan.validUntil}${expired ? '（已过期，扫描会被拒绝）' : notYetValid ? '（尚未生效）' : ''}`,
  )
  lines.push(`- 计划扫描 ${plan.plannedHosts} 个目标、${plan.plannedChecks} 次 TCP 连接`)
  lines.push('')
  lines.push('可扫描目标：')
  if (assets.length === 0) lines.push('  （无）')
  for (const asset of assets) {
    const where = asset.address || `${asset.target}（域名，执行时解析）`
    const kind = asset.kind === 'hostname' ? '域名（解析后判定公网/内网）' : asset.isPublic ? '公网（已授权，风险上调）' : '内网/回环'
    lines.push(`  - ${asset.name}：${where} [${kind}] 端口 ${asset.ports.join(', ')}`)
  }
  lines.push('')
  lines.push('范围缺口（未授权、不会扫描）：')
  if (plan.scopeGaps.length === 0) {
    lines.push('  （无）')
  } else {
    for (const gap of plan.scopeGaps) {
      lines.push(`  - ${gap.name}：${gap.target} → ${gap.address}（${gap.reason === 'public-not-authorized' ? '公网地址未授权' : gap.reason}）`)
    }
    lines.push('  处理：确认授权范围覆盖这些公网地址后，在对应资产上设置 "allowPublic": true（或清单级 "allowPublicTargets": true）并重新巡检。')
  }
  if (plan.warnings.length > 0) {
    lines.push('')
    lines.push('注意：')
    for (const warning of plan.warnings) lines.push(`  - ${warning}`)
  }
  process.stdout.write(`${lines.join('\n')}\n`)
  return 0
}

async function cmdDashboard(rest) {
  const { positional, opts } = parseOptions(rest, { value: ['output'], bool: ['json', 'help'] })
  if (opts.help) {
    showHelp('dashboard')
    return 0
  }
  const target = positional[0]
  if (!target) throw new UsageError('缺少授权范围清单 JSON 路径（与 asset_scan 使用的相同）')
  if (positional.length > 1) throw new UsageError(`多余的参数：${positional.slice(1).join(' ')}`)
  const args = { path: target }
  if (opts.output) args.output = opts.output
  const result = await assetDashboardTool.execute(args)
  if (opts.json) {
    const { text: _text, ...restValue } = result
    process.stdout.write(`${JSON.stringify({ tool: 'vuln-hunter', version: VERSION, ...restValue }, null, 2)}\n`)
  } else {
    process.stdout.write(`${result.text}\n`)
  }
  return 0
}

function cmdSelftest(rest) {
  if (rest.includes('--help') || rest.includes('-h')) {
    showHelp('selftest')
    return 0
  }
  const run = spawnSync(process.execPath, [SELFTEST_PATH, ...rest], { stdio: 'inherit' })
  return typeof run.status === 'number' ? run.status : 1
}

// ---------- 帮助 ----------

function showHelp(command) {
  const usage = [
    `vuln-hunter v${VERSION} — 依赖漏洞治理与授权资产盘点命令行工具（${REPO_URL}）`,
    '',
    '用法：node bin/vuln-hunter.mjs <命令> [参数] [选项]',
    '',
    '命令：',
    '  scan <清单>              扫描 package.json / lockfile（npm、pnpm、yarn、Cargo、go.mod）/ requirements.txt，输出 text（默认）、json、md 或 sarif',
    '  report <清单>            生成 Markdown 漏洞报告（默认写到清单同目录 vuln-report-时间戳.md；--output 指定路径）',
    '  lookup <生态> <包> <版本> 查询单个组件已知漏洞（如 lookup npm lodash 4.17.20）',
    '  fix <清单>               漏洞修复：默认 dry-run；--apply 执行清单改写；--install 同时 npm install（仅 npm）',
    '  inventory <授权清单>     导出授权资产台账（csv 默认 / json / md），不发起任何网络请求',
    '  scope <授权清单>         检查授权范围：目标分类（内网/公网/未授权缺口）与计划连接数，不发起任何网络请求',
    '  dashboard <授权清单>     根据本地历史快照生成单文件离线趋势看板（HTML），不发起任何网络请求',
    '  selftest                 运行插件自检（34 项）',
    '  version | --version      显示版本号',
    '  help [命令] | --help     显示帮助',
    '',
    'scan / report 选项：',
    '  --format text|json|md|sarif  输出格式（默认 text；report 默认 md）',
    '  --output <文件>              写入文件而不是打印到标准输出',
    '  --fail-on <级别>             CI 门禁：kev | critical | high | medium | low | any；命中则退出码 2',
    '  --ignore <文件>              忽略清单 JSON（默认自动读取清单同目录 .vuln-hunter-ignore.json）',
    '  --no-ignore                  不读取忽略清单',
    '',
    '忽略清单格式（.vuln-hunter-ignore.json）：',
    '  { "ignore": [ { "id": "GHSA-xxxx-xxxx-xxxx", "reason": "仅在开发环境使用", "expires": "2027-01-31" } ] }',
    '  id 可写漏洞编号、CVE 或别名；expires 可选（YYYY-MM-DD，到期后自动恢复告警）；也支持直接写字符串数组。',
    '',
    '退出码：0 成功 / 门禁通过；1 执行失败或参数错误；2 门禁未通过（仅 --fail-on 触发）。',
    '',
    '示例：',
    '  node bin/vuln-hunter.mjs scan package-lock.json --fail-on high',
    '  node bin/vuln-hunter.mjs scan pnpm-lock.yaml --format json',
    '  node bin/vuln-hunter.mjs scan . --format sarif --output vuln-hunter.sarif --fail-on kev',
    '  node bin/vuln-hunter.mjs report package.json --output vuln-report.md',
    '  node bin/vuln-hunter.mjs fix package.json                 # dry-run 修复方案',
    '  node bin/vuln-hunter.mjs fix package.json --apply --install',
    '  node bin/vuln-hunter.mjs lookup npm lodash 4.17.20 --format json',
    '  node bin/vuln-hunter.mjs inventory examples/authorized-scope.local-demo.json --format md',
    '  node bin/vuln-hunter.mjs scope examples/authorized-scope.local-demo.json',
    '  node bin/vuln-hunter.mjs dashboard examples/authorized-scope.local-demo.json --output asset-dashboard.html',
  ].join('\n')

  if (!command) {
    console.log(usage)
    return
  }
  const detail = {
    scan: 'scan：扫描依赖清单并把结果打印到标准输出；配 --fail-on 作为 CI 门禁（未通过退出码 2）；配 --format sarif --output 可上传 GitHub Code Scanning。',
    report: 'report：生成 Markdown 报告文件，默认写到清单所在目录 vuln-report-YYYYMMDD-HHmmss.md；支持与 scan 相同的 --fail-on / --ignore / --no-ignore。',
    lookup: 'lookup：查询单个组件指定版本的 OSV 漏洞并富化 EPSS / KEV，按 KEV > 严重度 > EPSS 排序。',
    fix: 'fix：默认 dry-run 只给修复计划；加 --apply 才修改清单（先备份 .bak-时间戳）；加 --install 在 npm 项目执行 npm install。',
    inventory: 'inventory：只读取授权清单和本地历史快照，导出资产台账（csv/json/md），不发起任何网络请求。',
    scope: 'scope：只读取授权清单，列出可扫描目标与分类（内网/公网已授权/域名）、公网未授权范围缺口及计划连接数，不发起任何网络请求。',
    dashboard: 'dashboard：只读取授权清单与本地历史快照，生成单文件离线趋势看板 HTML（开放端口/风险等级趋势、快照时间线、端口生命周期），不发起任何网络请求。',
    selftest: 'selftest：运行 34 项自检（需要联网访问 OSV / EPSS / KEV / endoflife.date）。',
  }[command]
  console.log(detail ? `${detail}\n\n运行 node bin/vuln-hunter.mjs --help 查看全部命令与选项。` : usage)
}

// ---------- 入口 ----------

async function main() {
  const argv = process.argv.slice(2)
  if (argv.length === 0) {
    showHelp()
    return 1
  }
  const [command, ...rest] = argv
  if (command === '--help' || command === '-h' || command === 'help') {
    showHelp(rest[0])
    return 0
  }
  if (command === '--version' || command === '-v' || command === 'version') {
    console.log(VERSION)
    return 0
  }
  switch (command) {
    case 'scan':
      return cmdScan(rest, { reportMode: false })
    case 'report':
      return cmdScan(rest, { reportMode: true })
    case 'lookup':
      return cmdLookup(rest)
    case 'fix':
      return cmdFix(rest)
    case 'inventory':
      return cmdInventory(rest)
    case 'scope':
      return cmdScope(rest)
    case 'dashboard':
      return cmdDashboard(rest)
    case 'selftest':
      return cmdSelftest(rest)
    default:
      throw new UsageError(`未知命令：${command}（运行 node bin/vuln-hunter.mjs --help 查看可用命令）`)
  }
}

main()
  .then((code) => {
    process.exitCode = code
  })
  .catch((error) => {
    console.error(error instanceof UsageError ? error.message : `执行失败：${error?.message ?? error}`)
    process.exitCode = 1
  })
