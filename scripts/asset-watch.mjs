#!/usr/bin/env node
/**
 * 资产巡检命令行入口（用于 Windows 任务计划 / cron 定时巡检）。
 *
 * 用法：
 *   node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> [--output 报告.md|卡片.html] [--no-history] [--fail-on-new] [--json]
 *
 * 退出码：0 正常；1 执行失败；2 发现新增开放端口（仅当传入 --fail-on-new）
 */

import { assetScanTool } from '../index.js'

function parseArgs(argv) {
  const out = { positional: [], flags: {} }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg.startsWith('--')) {
      const key = arg.slice(2)
      if (key === 'no-history' || key === 'fail-on-new' || key === 'json') {
        out.flags[key] = true
      } else if (key === 'confirm' || key === 'output') {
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

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2))
  const scopePath = positional[0]
  if (!scopePath) {
    console.error(
      '用法：node scripts/asset-watch.mjs <授权清单.json> --confirm <授权编号> [--output 报告.md|卡片.html] [--no-history] [--fail-on-new] [--json]',
    )
    process.exit(1)
  }
  if (!flags.confirm) {
    console.error('缺少 --confirm <授权编号>：必须与授权清单中的 authorizationRef 完全一致才会发包')
    process.exit(1)
  }
  const args = { path: scopePath, confirm: flags.confirm }
  if (flags.output) args.output = flags.output
  if (flags['no-history']) args.history = false
  const result = await assetScanTool.execute(args)
  if (flags.json) {
    const { text: _text, ...rest } = result
    console.log(JSON.stringify(rest, null, 2))
  } else {
    console.log(`[${new Date().toISOString()}] ${result.text}`)
  }
  if (flags['fail-on-new'] && result.diff.added.length > 0) {
    console.error(`发现 ${result.diff.added.length} 个新增开放端口`)
    process.exit(2)
  }
}

main().catch((error) => {
  console.error(`巡检失败：${error?.message ?? error}`)
  process.exit(1)
})
