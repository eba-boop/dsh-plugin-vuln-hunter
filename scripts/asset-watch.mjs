#!/usr/bin/env node
/**
 * 资产巡检命令行入口（一次性巡检 / 常驻循环 / 注册系统定时任务）。
 *
 * 用法：
 *   node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> [--output 报告.md|卡片.html] [--no-history] [--fail-on-new] [--json]
 *     [--webhook <URL>] [--webhook-type auto|wecom|dingtalk|feishu|generic] [--webhook-secret <加签密钥>] [--webhook-always]
 *     [--dashboard] [--dashboard-output <看板.html>]
 *     [--watch] [--every 30m] [--max-runs N]
 *     [--install-task | --uninstall-task | --task-status | --print-task] [--task-name 名称] [--task-time 09:00] [--no-dashboard]
 *
 * Webhook 地址与加签密钥也可用环境变量 VULN_HUNTER_WEBHOOK_URL / VULN_HUNTER_WEBHOOK_SECRET 提供。
 * 退出码：0 正常（含常驻模式正常停止）；1 执行失败；2 发现新增开放端口（仅一次性运行且传入 --fail-on-new）
 */

import { existsSync } from 'node:fs'
import { mkdir, unlink, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { assetDashboardTool, assetScanTool } from '../index.js'

const SCRIPT_PATH = fileURLToPath(import.meta.url)

function printUsage() {
  console.log(
    [
      '用法：node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> [选项]',
      '',
      '巡检选项：',
      '  --output <文件.md|.html>        写出 Markdown 报告或单文件 HTML 巡检卡片（含最近趋势）',
      '  --no-history                    不写历史快照、不做对比',
      '  --fail-on-new                   一次性运行发现新增开放端口时退出码 2',
      '  --json                          输出结构化 JSON（常驻模式下每轮一行）',
      '  --webhook <URL>                 巡检完成后推送 Webhook（也可用环境变量 VULN_HUNTER_WEBHOOK_URL）',
      '  --webhook-type <类型>           auto|wecom|dingtalk|feishu|generic',
      '  --webhook-secret <密钥>         钉钉/飞书加签密钥（也可用 VULN_HUNTER_WEBHOOK_SECRET）',
      '  --webhook-always                每次都推送（巡检日报）',
      '  --dashboard                     巡检后生成/更新趋势看板 HTML',
      '  --dashboard-output <文件.html>  趋势看板输出路径（默认 <清单名>-dashboard.html）',
      '',
      '常驻与定时：',
      '  --watch                         常驻循环巡检（Ctrl+C 停止；每轮重新读取授权清单，改配置无需重启）',
      '  --every <间隔>                  巡检间隔，如 30s、15m、1h、1d（默认 30m；用于 --watch 与定时任务）',
      '  --max-runs <N>                  最多运行 N 轮后退出（调试用，隐含 --watch）',
      '  --install-task                  注册系统定时任务（Windows 计划任务 / Linux crontab / macOS launchd）',
      '  --uninstall-task                删除已注册的定时任务',
      '  --task-status                   查看定时任务是否已注册',
      '  --print-task                    只打印将注册的定时任务命令/配置，不实际注册',
      '  --task-name <名称>              定时任务名称（默认 vuln-hunter-watch-<清单名>）',
      '  --task-time <HH:MM>             每天/多天执行时的触发时间（默认 09:00）',
      '  --no-dashboard                  注册定时任务时不附带 --dashboard',
    ].join('\n'),
  )
}

function parseArgs(argv) {
  const out = { positional: [], flags: {} }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '-h') {
      out.flags.help = true
    } else if (arg.startsWith('--')) {
      const key = arg.slice(2)
      if (
        [
          'no-history',
          'fail-on-new',
          'json',
          'webhook-always',
          'watch',
          'dashboard',
          'no-dashboard',
          'print-task',
          'install-task',
          'uninstall-task',
          'task-status',
        ].includes(key)
      ) {
        out.flags[key] = true
      } else if (
        [
          'confirm',
          'output',
          'webhook',
          'webhook-type',
          'webhook-secret',
          'every',
          'max-runs',
          'dashboard-output',
          'task-name',
          'task-time',
        ].includes(key)
      ) {
        const value = argv[i + 1]
        if (value === undefined || value.startsWith('--')) throw new Error(`参数 --${key} 需要一个值`)
        out.flags[key] = value
        i += 1
      } else {
        throw new Error(`未知参数：${arg}`)
      }
    } else {
      out.positional.push(arg)
    }
  }
  return out
}

function parseEvery(raw) {
  const text = String(raw ?? '30m').trim().toLowerCase()
  const match = /^(\d+)\s*([smhd])$/.exec(text)
  if (!match) throw new Error('--every 格式应为 <数字><单位>（单位 s/m/h/d），例如 30s、15m、1h、1d')
  const value = Number(match[1])
  if (!Number.isFinite(value) || value < 1) throw new Error('--every 需要大于 0 的时间间隔')
  const ms = value * { s: 1000, m: 60000, h: 3600000, d: 86400000 }[match[2]]
  if (ms < 1000) throw new Error('--every 最小间隔为 1s')
  return { ms, text }
}

function formatDuration(ms) {
  if (ms % 86400000 === 0) return `${ms / 86400000}d`
  if (ms % 3600000 === 0) return `${ms / 3600000}h`
  if (ms % 60000 === 0) return `${ms / 60000}m`
  return `${Math.round(ms / 1000)}s`
}

function parsePositiveInt(raw, label) {
  const value = Number(raw)
  if (!Number.isInteger(value) || value < 1) throw new Error(`${label} 需要是正整数`)
  return value
}

function buildScanArgs(flags, scopePath) {
  const args = { path: scopePath, confirm: flags.confirm }
  if (flags.output) args.output = flags.output
  if (flags['no-history']) args.history = false
  // Webhook 地址与加签密钥都可用环境变量提供，避免密钥出现在命令行历史或任务计划定义里
  const webhook = flags.webhook || process.env.VULN_HUNTER_WEBHOOK_URL || ''
  const webhookSecret = flags['webhook-secret'] || process.env.VULN_HUNTER_WEBHOOK_SECRET || ''
  if (webhook) args.webhook = webhook
  if (flags['webhook-type']) args.webhookType = flags['webhook-type']
  if (webhookSecret) args.webhookSecret = webhookSecret
  if (flags['webhook-always']) args.webhookAlways = true
  return args
}

async function runRound(flags, scopePath, round) {
  const result = await assetScanTool.execute(buildScanArgs(flags, scopePath))
  let dashboardPath = ''
  if (flags.dashboard && !flags['no-dashboard'] && result.mode === 'scanned') {
    try {
      const dashArgs = { path: scopePath }
      if (flags['dashboard-output']) dashArgs.output = flags['dashboard-output']
      const dash = await assetDashboardTool.execute(dashArgs)
      dashboardPath = dash.outputPath
    } catch (error) {
      console.error(`[${new Date().toISOString()}] 趋势看板生成失败：${error?.message ?? error}`)
    }
  }
  let exitCode = 0
  if (flags['fail-on-new'] && result.diff.added.length > 0) {
    console.error(`发现 ${result.diff.added.length} 个新增开放端口`)
    exitCode = 2
  }
  if (flags.json) {
    const { text: _text, ...rest } = result
    if (dashboardPath) rest.dashboardPath = dashboardPath
    console.log(JSON.stringify(rest, null, flags.watch || flags['max-runs'] ? 0 : 2))
  } else {
    const prefix = round ? `[${new Date().toISOString()}] [第 ${round} 轮]` : `[${new Date().toISOString()}]`
    const suffix = dashboardPath ? `趋势看板已更新：${dashboardPath}。` : ''
    console.log(`${prefix} ${result.text}${suffix}`)
  }
  return { result, exitCode, dashboardPath }
}

function sleepInterruptible(ms, isStopping, register) {
  return new Promise((resolvePromise) => {
    if (isStopping()) {
      resolvePromise()
      return
    }
    const timer = setTimeout(() => {
      register(null)
      resolvePromise()
    }, ms)
    register(() => {
      clearTimeout(timer)
      resolvePromise()
    })
  })
}

async function runWatch(flags, scopePath, interval, maxRuns) {
  // 启动前先做一次 dry-run 预检：授权清单/有效期/Webhook 参数有问题立即失败，不带病常驻
  const preflightArgs = buildScanArgs(flags, scopePath)
  delete preflightArgs.confirm
  delete preflightArgs.output
  const preflight = await assetScanTool.execute(preflightArgs)
  if (preflight.authorizationRef !== flags.confirm) {
    throw new Error('授权确认不匹配：--confirm 必须与授权清单中的 authorizationRef 完全一致；未发送任何网络请求')
  }
  let stopping = false
  let wake = null
  const stop = () => {
    stopping = true
    if (wake) wake()
  }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
  const log = (message) => {
    if (flags.json) console.error(message)
    else console.log(message)
  }
  log(
    `[${new Date().toISOString()}] 常驻巡检已启动：范围「${preflight.scope}」，间隔 ${formatDuration(interval.ms)}${
      maxRuns ? `，最多 ${maxRuns} 轮` : ''
    }（Ctrl+C 停止；每轮重新读取授权清单）`,
  )
  let round = 0
  while (!stopping) {
    round += 1
    try {
      await runRound(flags, scopePath, round)
    } catch (error) {
      // 单轮失败（如授权临时过期、文件被改坏）不退出常驻循环，记录后等待下一轮重试
      console.error(`[${new Date().toISOString()}] [第 ${round} 轮] 巡检失败：${error?.message ?? error}`)
    }
    if (maxRuns && round >= maxRuns) break
    if (stopping) break
    log(`[${new Date().toISOString()}] 下一轮巡检将在 ${formatDuration(interval.ms)} 后开始（Ctrl+C 停止）`)
    await sleepInterruptible(interval.ms, () => stopping, (fn) => {
      wake = fn
    })
  }
  log(`[${new Date().toISOString()}] 常驻巡检已停止（共完成 ${round} 轮）`)
  return 0
}

// ---------- 系统定时任务注册（Windows schtasks / Linux crontab / macOS launchd） ----------

function sanitizeName(value) {
  return (
    String(value ?? '')
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'scope'
  )
}

function defaultTaskName(scopePath) {
  const base = sanitizeName(resolve(scopePath).split(/[\\/]/).pop().replace(/\.[^.]+$/, ''))
  return `vuln-hunter-watch-${base}`
}

function buildTaskSpec(flags, scopePath, interval) {
  const commandArgs = [SCRIPT_PATH, scopePath, '--confirm', flags.confirm || '']
  if (flags.output) commandArgs.push('--output', flags.output)
  if (flags['no-history']) commandArgs.push('--no-history')
  if (flags['fail-on-new']) commandArgs.push('--fail-on-new')
  const webhook = flags.webhook || process.env.VULN_HUNTER_WEBHOOK_URL || ''
  if (webhook) {
    commandArgs.push('--webhook', webhook)
    if (flags['webhook-type']) commandArgs.push('--webhook-type', flags['webhook-type'])
  }
  const secret = flags['webhook-secret'] || process.env.VULN_HUNTER_WEBHOOK_SECRET || ''
  if (secret) commandArgs.push('--webhook-secret', secret)
  if (flags['webhook-always']) commandArgs.push('--webhook-always')
  if (!flags['no-dashboard']) {
    commandArgs.push('--dashboard')
    if (flags['dashboard-output']) commandArgs.push('--dashboard-output', flags['dashboard-output'])
  }
  const taskTime = flags['task-time'] || '09:00'
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(taskTime)) throw new Error('--task-time 需要 HH:MM 格式（例如 09:00）')
  return {
    name: String(flags['task-name'] || defaultTaskName(scopePath)).trim(),
    nodePath: process.execPath,
    args: commandArgs,
    interval,
    taskTime,
    scopePath,
  }
}

function winQuote(value) {
  return /[\s"]/.test(value) ? `"${String(value).replace(/"/g, '\\"')}"` : String(value)
}

function windowsSchedule(spec) {
  const minutes = Math.max(1, Math.round(spec.interval.ms / 60000))
  if (minutes < 60) return { args: ['/SC', 'MINUTE', '/MO', String(minutes)], label: `每 ${minutes} 分钟` }
  if (minutes % 60 === 0 && minutes / 60 < 24) {
    return { args: ['/SC', 'HOURLY', '/MO', String(minutes / 60)], label: `每 ${minutes / 60} 小时` }
  }
  const days = Math.max(1, Math.round(minutes / 1440))
  return { args: ['/SC', 'DAILY', '/MO', String(days), '/ST', spec.taskTime], label: `每 ${days} 天 ${spec.taskTime}` }
}

function windowsPlan(spec) {
  const tr = [spec.nodePath, ...spec.args].map(winQuote).join(' ')
  const schedule = windowsSchedule(spec)
  const args = ['/Create', '/F', '/TN', spec.name, '/TR', tr, ...schedule.args]
  return {
    args,
    schedule,
    preview: `schtasks /Create /F /TN "${spec.name}" /TR "${tr.replace(/"/g, '\\"')}" ${schedule.args.join(' ')}`,
  }
}

function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`
}

function cronSchedule(spec) {
  const minutes = Math.max(1, Math.round(spec.interval.ms / 60000))
  const [hh, mm] = spec.taskTime.split(':').map(Number)
  if (minutes < 60) return { expr: `*/${minutes} * * * *`, label: `每 ${minutes} 分钟` }
  if (minutes % 60 === 0 && minutes / 60 < 24) {
    return { expr: `0 */${minutes / 60} * * *`, label: `每 ${minutes / 60} 小时` }
  }
  const days = Math.max(1, Math.round(minutes / 1440))
  return { expr: `${mm} ${hh} */${days} * *`, label: `每 ${days} 天 ${spec.taskTime}` }
}

function cronMarker(spec) {
  return `# vuln-hunter-watch:${spec.name}`
}

function cronLine(spec) {
  const schedule = cronSchedule(spec)
  const command = [spec.nodePath, ...spec.args].map(shQuote).join(' ')
  return { schedule, line: `${schedule.expr} ${command} ${cronMarker(spec)}` }
}

function escapeXml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function launchAgentSpec(spec) {
  const label = `com.vuln-hunter.watch.${sanitizeName(spec.name)}`
  const plistPath = join(homedir(), 'Library', 'LaunchAgents', `${label}.plist`)
  const args = [spec.nodePath, ...spec.args].map((item) => `      <string>${escapeXml(item)}</string>`).join('\n')
  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${escapeXml(label)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    args,
    '  </array>',
    '  <key>StartInterval</key>',
    `  <integer>${Math.max(60, Math.round(spec.interval.ms / 1000))}</integer>`,
    '  <key>RunAtLoad</key>',
    '  <true/>',
    '</dict>',
    '</plist>',
    '',
  ].join('\n')
  return { label, plistPath, xml }
}

function runCommand(program, args, options = {}) {
  const run = spawnSync(program, args, { encoding: 'utf8', windowsHide: true, ...options })
  if (run.error) throw new Error(`无法执行 ${program}：${run.error.message ?? run.error}`)
  return run
}

async function runTaskAction(action, spec, flags) {
  if ((action === 'install' || action === 'print-task') && !flags.confirm) {
    throw new Error('缺少 --confirm <授权编号>：定时任务命令需要与授权清单中的 authorizationRef 一致')
  }
  const platform = process.platform
  if ((action === 'install' || action === 'print-task') && !flags.webhook && process.env.VULN_HUNTER_WEBHOOK_URL) {
    console.error('注意：当前从环境变量 VULN_HUNTER_WEBHOOK_URL 读取的 Webhook 地址会被写入定时任务定义。')
  }
  if ((action === 'install' || action === 'print-task') && !flags['webhook-secret'] && process.env.VULN_HUNTER_WEBHOOK_SECRET) {
    console.error('注意：当前从环境变量 VULN_HUNTER_WEBHOOK_SECRET 读取的加签密钥会被写入定时任务定义，请注意任务定义的访问权限。')
  }
  if (action === 'print-task') {
    if (platform === 'win32') {
      const plan = windowsPlan(spec)
      console.log(`定时任务名称：${spec.name}（${plan.schedule.label}）`)
      console.log(plan.preview)
      console.log('（仅预览，未注册任务；确认无误后用 --install-task 注册）')
    } else if (platform === 'darwin') {
      const agent = launchAgentSpec(spec)
      console.log(`定时任务：LaunchAgent ${agent.label}（每 ${formatDuration(spec.interval.ms)}，写入 ${agent.plistPath}）`)
      console.log(agent.xml)
    } else {
      const plan = cronLine(spec)
      console.log(`定时任务名称：${spec.name}（${plan.schedule.label}，写入当前用户 crontab）`)
      console.log(plan.line)
    }
    return 0
  }
  if (platform === 'win32') {
    if (action === 'install') {
      const plan = windowsPlan(spec)
      const run = runCommand('schtasks', plan.args)
      if (run.status !== 0) throw new Error(`schtasks 注册失败：${(run.stderr || run.stdout || '').trim()}`)
      console.log(`已注册 Windows 计划任务：${spec.name}（${plan.schedule.label}）`)
      console.log(plan.preview)
      console.log('查看：schtasks /Query /TN "' + spec.name + '" /V /FO LIST；删除：node scripts/asset-watch.mjs <授权清单> --uninstall-task')
      if (!flags['no-dashboard']) console.log('任务每次巡检后会同时更新趋势看板（默认 <清单名>-dashboard.html）。')
      return 0
    }
    if (action === 'uninstall') {
      const run = runCommand('schtasks', ['/Delete', '/TN', spec.name, '/F'])
      if (run.status !== 0) throw new Error(`删除 Windows 计划任务失败：${(run.stderr || run.stdout || '').trim()}`)
      console.log(`已删除 Windows 计划任务：${spec.name}`)
      return 0
    }
    const run = runCommand('schtasks', ['/Query', '/TN', spec.name])
    console.log(run.status === 0 ? `定时任务已注册：${spec.name}` : `定时任务未注册：${spec.name}`)
    return 0
  }
  if (platform === 'darwin') {
    const agent = launchAgentSpec(spec)
    if (action === 'install') {
      await mkdir(dirname(agent.plistPath), { recursive: true })
      await writeFile(agent.plistPath, agent.xml, 'utf8')
      runCommand('launchctl', ['unload', agent.plistPath])
      const run = runCommand('launchctl', ['load', '-w', agent.plistPath])
      if (run.status !== 0) throw new Error(`launchctl 加载失败：${(run.stderr || run.stdout || '').trim()}`)
      console.log(`已注册 macOS LaunchAgent：${agent.label}（每 ${formatDuration(spec.interval.ms)}）→ ${agent.plistPath}`)
      return 0
    }
    if (action === 'uninstall') {
      runCommand('launchctl', ['unload', agent.plistPath])
      if (existsSync(agent.plistPath)) await unlink(agent.plistPath)
      console.log(`已删除 macOS LaunchAgent：${agent.label}`)
      return 0
    }
    console.log(existsSync(agent.plistPath) ? `定时任务已注册：${agent.label}（${agent.plistPath}）` : `定时任务未注册：${agent.label}`)
    return 0
  }
  // Linux 及其他 POSIX：使用当前用户 crontab
  const marker = cronMarker(spec)
  const current = runCommand('crontab', ['-l'])
  const existing = current.status === 0 ? current.stdout.split(/\r?\n/).filter((line) => line.trim()) : []
  const ours = existing.filter((line) => line.includes(marker))
  if (action === 'install') {
    const plan = cronLine(spec)
    const kept = existing.filter((line) => !line.includes(marker))
    kept.push(plan.line)
    const write = runCommand('crontab', ['-'], { input: `${kept.join('\n')}\n` })
    if (write.status !== 0) throw new Error(`写入 crontab 失败：${(write.stderr || write.stdout || '').trim()}`)
    console.log(`已注册 crontab 定时任务：${spec.name}（${plan.schedule.label}）`)
    console.log(plan.line)
    return 0
  }
  if (action === 'uninstall') {
    if (ours.length === 0) {
      console.log(`定时任务未注册：${spec.name}`)
      return 0
    }
    const kept = existing.filter((line) => !line.includes(marker))
    const write = runCommand('crontab', ['-'], { input: kept.length > 0 ? `${kept.join('\n')}\n` : '' })
    if (write.status !== 0) throw new Error(`更新 crontab 失败：${(write.stderr || write.stdout || '').trim()}`)
    console.log(`已删除 crontab 定时任务：${spec.name}`)
    return 0
  }
  console.log(ours.length > 0 ? `定时任务已注册：${spec.name}` : `定时任务未注册：${spec.name}`)
  return 0
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2))
  if (flags.help) {
    printUsage()
    return 0
  }
  const rawScope = positional[0]
  if (!rawScope) {
    printUsage()
    return 1
  }
  const scopePath = resolve(rawScope)
  const taskAction = flags['print-task']
    ? 'print-task'
    : flags['install-task']
      ? 'install'
      : flags['uninstall-task']
        ? 'uninstall'
        : flags['task-status']
          ? 'status'
          : ''
  const interval = parseEvery(flags.every)
  if (taskAction) {
    const spec = buildTaskSpec(flags, scopePath, interval)
    return runTaskAction(taskAction, spec, flags)
  }
  if (!flags.confirm) {
    console.error('缺少 --confirm <授权编号>：必须与授权清单中的 authorizationRef 完全一致才会发包')
    return 1
  }
  if (flags.watch || flags['max-runs'] !== undefined) {
    const maxRuns = flags['max-runs'] !== undefined ? parsePositiveInt(flags['max-runs'], '--max-runs') : 0
    return runWatch(flags, scopePath, interval, maxRuns)
  }
  const { exitCode } = await runRound(flags, scopePath, 0)
  return exitCode
}

main()
  .then((code) => {
    process.exitCode = code
  })
  .catch((error) => {
    console.error(`巡检失败：${error?.message ?? error}`)
    process.exitCode = 1
  })
