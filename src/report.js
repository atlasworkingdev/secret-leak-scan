const useColor = (stream) => (stream.isTTY || Boolean(process.env.FORCE_COLOR)) && !process.env.NO_COLOR;

function palette(enabled) {
  const wrap = (code) => (text) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : String(text));
  return { red: wrap('31'), yellow: wrap('33'), green: wrap('32'), dim: wrap('2'), bold: wrap('1'), cyan: wrap('36') };
}

/** Wraps `text` to `width` columns, prefixing continuation lines with `indent`. */
export function wrap(text, width = 88, indent = '       ') {
  const words = text.split(/\s+/);
  const out = [];
  let line = '';
  for (const word of words) {
    if (line && line.length + 1 + word.length > width - indent.length) {
      out.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) out.push(line);
  return out.join(`\n${indent}`);
}

export function formatText(result, { color = useColor(process.stdout) } = {}) {
  const c = palette(color);
  const badge = { high: c.red('HIGH  '), medium: c.yellow('MEDIUM'), low: c.dim('LOW   ') };
  const lines = [];

  lines.push(c.bold('secret-leak-scan'));
  lines.push(c.dim(`${result.files} files scanned${result.history ? ' + full git history' : ''}`));
  lines.push('');

  if (result.findings.length === 0) {
    lines.push(c.green('✔ No exposed secrets found.'));
    return lines.join('\n');
  }

  for (const f of result.findings) {
    const location = f.line ? `${f.file}:${f.line}` : f.file;
    const where = f.commit ? `${location} ${c.dim(`(commit ${f.commit})`)}` : location;
    lines.push(`${badge[f.severity]} ${c.bold(f.title)}${f.secret ? `  ${c.dim(f.secret)}` : ''}`);
    lines.push(`       ${c.cyan(where)}`);
    lines.push(`       ${wrap(f.detail)}`);
    lines.push(`       ${c.green('Fix:')} ${wrap(f.fix, 83, '       ')}`);
    lines.push('');
  }

  const { high, medium, low } = result.summary;
  lines.push(`${c.bold(String(result.findings.length))} issue(s): ${c.red(`${high} high`)}, ${c.yellow(`${medium} medium`)}, ${low} low`);
  return lines.join('\n');
}

export function formatJson(result) {
  return JSON.stringify(result, null, 2);
}
