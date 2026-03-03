import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, relative, extname, basename } from 'node:path';
import { spawnSync } from 'node:child_process';
import { DETECTORS, PUBLIC_SECRET_VAR, mask } from './detectors.js';

export const SEVERITY_ORDER = { high: 3, medium: 2, low: 1 };

const IGNORED_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.svelte-kit', '.vercel', '.netlify', '.turbo', '.cache',
  'coverage', 'vendor', '.venv', 'venv', '__pycache__', '.expo', 'Pods',
]);
const SKIPPED_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'composer.lock', 'Cargo.lock', 'poetry.lock']);
const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svgz', '.pdf', '.zip', '.gz', '.tgz', '.mp4', '.mov', '.mp3',
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.wasm', '.exe', '.dll', '.so', '.dylib', '.jar', '.class',
]);
const MAX_FILE_SIZE = 2 * 1024 * 1024;
const IGNORE_MARKER = /secret-leak-scan:ignore/;
const ENV_EXAMPLE = /\.(example|sample|template|dist|defaults)$/i;

/** Every text file under root that could hold a secret (dotfiles included). */
export function collectFiles(root) {
  const files = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!IGNORED_DIRS.has(e.name)) walk(full);
      } else if (e.isFile() && !SKIPPED_FILES.has(e.name) && !BINARY_EXT.has(extname(e.name).toLowerCase())) {
        try {
          if (statSync(full).size > MAX_FILE_SIZE) continue;
          const buf = readFileSync(full);
          if (buf.includes(0)) continue; // binary
          files.push({ relPath: relative(root, full).split('\\').join('/'), content: buf.toString('utf8') });
        } catch {
          // unreadable: skip
        }
      }
    }
  };
  walk(root);
  return files.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

/** Rough guess of whether a file ends up in the browser. */
export function isClientFile(relPath, content) {
  if (/^(public|static|www)\//.test(relPath)) return true;
  if (/\.(html|vue|svelte)$/.test(relPath)) return true;
  if (/^\s*['"]use client['"]/m.test(content)) return true;
  if (/(^|\/)(components|hooks|composables)\//.test(relPath)) return true;
  return false;
}

/** Scans text and returns raw matches: { detector, secret, line, column }. */
export function scanText(content) {
  const matches = [];
  const lines = content.split('\n');
  const lineStarts = [0];
  for (const l of lines) lineStarts.push(lineStarts[lineStarts.length - 1] + l.length + 1);
  const locate = (index) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, column: index - lineStarts[lo] + 1 };
  };

  for (const detector of DETECTORS) {
    for (const m of content.matchAll(detector.regex)) {
      if (detector.validate && !detector.validate(m[0])) continue;
      const pos = locate(m.index);
      if (IGNORE_MARKER.test(lines[pos.line - 1])) continue;
      matches.push({ detector, secret: m[0], ...pos });
    }
  }
  const seenVars = new Set();
  for (const m of content.matchAll(PUBLIC_SECRET_VAR)) {
    const name = m[1] ?? m[2];
    const pos = locate(m.index + m[0].indexOf(name));
    if (IGNORE_MARKER.test(lines[pos.line - 1]) || seenVars.has(`${name}:${pos.line}`)) continue;
    seenVars.add(`${name}:${pos.line}`);
    matches.push({ detector: PUBLIC_VAR_DETECTOR, secret: name, ...pos });
  }
  return matches;
}

const PUBLIC_VAR_DETECTOR = {
  id: 'public-env-secret',
  name: 'Secret in a browser-exposed variable',
  severity: 'high',
  mask: (s) => s,
};

function toFinding(match, relPath, content, extra = {}) {
  const { detector } = match;
  const client = detector.id !== 'public-env-secret' && isClientFile(relPath, content);
  let detail;
  if (detector.id === 'public-env-secret') {
    detail = `${match.secret} is inlined into the JavaScript sent to every visitor. Anything named with this prefix is public.`;
  } else if (client) {
    detail = 'This file is bundled into the frontend: the key is readable by anyone who opens your site.';
  } else {
    detail = detector.note ?? 'Anyone with read access to this code (or a public repo) can use this key.';
  }
  return {
    id: detector.id,
    severity: detector.severity,
    title: detector.name,
    file: relPath,
    line: match.line,
    column: match.column,
    secret: (detector.mask ?? mask)(match.secret),
    exposure: client ? 'client' : 'source',
    detail,
    fix:
      detector.id === 'public-env-secret'
        ? 'Rename the variable without the public prefix and only read it in server code (API route, edge function).'
        : 'Revoke / roll this key in the provider dashboard first (deleting the line is not enough), then load it from a server-side environment variable.',
    ...extra,
  };
}

// --- .env files and .gitignore ----------------------------------------------------------

function globToRegex(glob) {
  const re = glob
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '\u0000')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\u0000/g, '.*');
  return new RegExp(`^${re}$`);
}

/** Minimal .gitignore evaluation (root file, *, **, ?, negation). */
export function isIgnored(relPath, gitignore) {
  let ignored = false;
  for (const raw of gitignore.split('\n')) {
    let pattern = raw.trim();
    if (!pattern || pattern.startsWith('#')) continue;
    const negate = pattern.startsWith('!');
    if (negate) pattern = pattern.slice(1);
    pattern = pattern.replace(/^\//, '').replace(/\/$/, '');
    const target = pattern.includes('/') ? relPath : basename(relPath);
    const re = globToRegex(pattern);
    const dirMatch = relPath.split('/').slice(0, -1).some((d) => globToRegex(pattern).test(d));
    if (re.test(target) || dirMatch) ignored = !negate;
  }
  return ignored;
}

function gitTrackedFiles(root) {
  const res = spawnSync('git', ['-C', root, 'ls-files', '-z'], { encoding: 'utf8' });
  if (res.status !== 0) return null;
  return new Set(res.stdout.split('\0').filter(Boolean));
}

function envFileFindings(root, files) {
  const findings = [];
  const gitignorePath = join(root, '.gitignore');
  const gitignore = existsSync(gitignorePath) ? readFileSync(gitignorePath, 'utf8') : '';
  const tracked = gitTrackedFiles(root);

  for (const f of files) {
    const name = basename(f.relPath);
    if (!/^\.env(\..+)?$/.test(name) || ENV_EXAMPLE.test(name)) continue;
    if (!/^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S/m.test(f.content)) continue;

    if (tracked?.has(f.relPath)) {
      findings.push({
        id: 'env-committed',
        severity: 'high',
        title: `${f.relPath} is committed to git`,
        file: f.relPath,
        line: null,
        detail: 'Everything in this file is in your repository history, and public if the repo is public.',
        fix: `git rm --cached ${f.relPath}, add it to .gitignore, then roll every key it contains.`,
      });
    } else if (!isIgnored(f.relPath, gitignore)) {
      findings.push({
        id: 'env-not-ignored',
        severity: 'medium',
        title: `${f.relPath} is not covered by .gitignore`,
        file: f.relPath,
        line: null,
        detail: 'The next "git add ." will commit it.',
        fix: 'Add ".env*" (and "!.env.example") to .gitignore.',
      });
    }
  }
  return findings;
}

// --- git history ------------------------------------------------------------------------

/** Finds secrets that were committed at some point, including ones deleted since. */
export function scanGitHistory(root) {
  const res = spawnSync(
    'git',
    ['-C', root, 'log', '-p', '--all', '--no-color', '--no-ext-diff', '-U0', '--pretty=format:commit %H'],
    { encoding: 'utf8', maxBuffer: 1024 * 1024 * 1024 },
  );
  if (res.status !== 0) throw new Error(`git history unavailable: ${res.stderr.trim() || 'not a git repository'}`);

  const found = new Map();
  let commit = null;
  let file = null;
  for (const line of res.stdout.split('\n')) {
    if (line.startsWith('commit ')) commit = line.slice(7, 19);
    else if (line.startsWith('+++ ')) file = line.slice(4).replace(/^b\//, '');
    else if (line.startsWith('+') && file && file !== '/dev/null') {
      for (const m of scanText(line.slice(1))) {
        // git log is newest first: overwriting keeps the commit that introduced the secret.
        found.set(`${m.detector.id}:${m.secret}`, { match: m, file, commit });
      }
    }
  }
  return [...found.values()];
}

// --- entry point ------------------------------------------------------------------------

export function scanProject(root, { history = false } = {}) {
  const files = collectFiles(root);
  const findings = [];
  const current = new Set();

  for (const f of files) {
    for (const m of scanText(f.content)) {
      current.add(`${m.detector.id}:${m.secret}`);
      findings.push(toFinding(m, f.relPath, f.content));
    }
  }
  findings.push(...envFileFindings(root, files));

  if (history) {
    for (const { match, file, commit } of scanGitHistory(root)) {
      if (current.has(`${match.detector.id}:${match.secret}`)) continue;
      findings.push(
        toFinding(match, file, '', {
          line: null,
          column: null,
          commit,
          exposure: 'history',
          detail: `Removed from the code, but still readable in git history (commit ${commit}). Anyone who clones the repo can get it.`,
        }),
      );
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.file.localeCompare(b.file) ||
      (a.line ?? 0) - (b.line ?? 0),
  );
  return {
    files: files.length,
    history,
    findings,
    summary: {
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      low: findings.filter((f) => f.severity === 'low').length,
    },
  };
}
