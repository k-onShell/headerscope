#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { auditUrl } from '../src/audit.js';

const USAGE = `Usage: headerscope <url> [options]

  --json              Print the report as JSON
  --min-grade <A-F>   Exit 1 when the grade is worse than this
  --timeout <ms>      Request timeout (default: 10000)
  -h, --help          Show this help

Exit codes: 0 ok, 1 below --min-grade, 2 error`;

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      json: { type: 'boolean' },
      'min-grade': { type: 'string' },
      timeout: { type: 'string', default: '10000' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  if (positionals.length !== 1) throw new Error('expected exactly one URL (see --help)');
  const minGrade = values['min-grade']?.toUpperCase();
  if (minGrade && !/^[ABCDF]$/.test(minGrade)) throw new Error('--min-grade must be A, B, C, D or F');
  const timeoutMs = Number(values.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new Error('--timeout must be a positive integer');

  const report = await auditUrl(positionals[0], { timeoutMs });
  if (values.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`${report.url} (HTTP ${report.status})\nGrade ${report.grade}  Score ${report.score}/100\n`);
    for (const { status, message, fix } of report.findings) {
      console.log(`[${status.toUpperCase()}] ${message}`);
      if (fix) console.log(`       Fix: ${fix}`);
    }
  }
  return minGrade && report.grade > minGrade ? 1 : 0;
}

try {
  process.exitCode = await main();
} catch (error) {
  console.error(`headerscope: ${error.cause?.message || error.message}`);
  process.exitCode = 2;
}
