#!/usr/bin/env node
import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { scanProject, SEVERITY_ORDER } from '../src/scan.js';
import { formatJson, formatText } from '../src/report.js';

const HELP = `Usage: secret-leak-scan [path] [options]

Finds API keys and secrets exposed in your code, your frontend bundle,
your .env files and (with --history) your git history.

Options:
  --history            Also scan every commit (finds keys you deleted but never rolled)
  --json               Print results as JSON (secrets stay masked)
  --fail-on <level>    Exit with code 1 when an issue of this level or higher is found
                       (high | medium | low | none, default: high)
  -h, --help           Show this help

Add "secret-leak-scan:ignore" on a line to skip it.
`;

function parseArgs(argv) {
  const opts = { path: '.', json: false, history: false, failOn: 'high' };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--history') opts.history = true;
    else if (arg === '--fail-on') opts.failOn = argv[++i];
    else if (arg.startsWith('--fail-on=')) opts.failOn = arg.split('=')[1];
    else if (arg.startsWith('-')) throw new Error(`Unknown option: ${arg}`);
    else opts.path = arg;
  }
  if (!['high', 'medium', 'low', 'none'].includes(opts.failOn)) {
    throw new Error(`--fail-on must be high, medium, low or none (got "${opts.failOn}")`);
  }
  return opts;
}

try {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(HELP);
    process.exit(0);
  }
  const root = resolve(opts.path);
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new Error(`Not a folder: ${opts.path}`);

  const result = scanProject(root, { history: opts.history });
  process.stdout.write((opts.json ? formatJson(result) : formatText(result)) + '\n');
  const threshold = SEVERITY_ORDER[opts.failOn] ?? Infinity;
  process.exit(result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold) ? 1 : 0);
} catch (err) {
  process.stderr.write(`secret-leak-scan: ${err.message}\n`);
  process.exit(2);
}
