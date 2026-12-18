import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { RULES, looksLikeReference, shannonEntropy } from './rules.mjs';

const SKIP_DIRECTORIES = new Set([
  '.git', 'node_modules', '.next', 'dist', 'build', '.venv', '__pycache__',
]);
const MAX_BYTES = 1024 * 1024;

export function mask(str) {
  return str.length <= 4 ? '***' : `${str.slice(0, 4)}***`;
}

function ignorePattern(line) {
  const directoriesOnly = line.endsWith('/');
  const pattern = directoriesOnly ? line.slice(0, -1) : line;
  const anchored = pattern.includes('/');
  const stripped = pattern.replace(/^\//, '');
  let source = '';
  for (let i = 0; i < stripped.length; i++) {
    const char = stripped[i];
    if (char === '*' && stripped[i + 1] === '*') {
      source += '.*';
      i++;
    } else if (char === '*') {
      source += '[^/]*';
    } else if (char === '?') {
      source += '[^/]';
    } else {
      source += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  return { directoriesOnly, anchored, regex: new RegExp(`^${source}$`) };
}

export async function scan(root, options = {}) {
  // Reserved for future options; defaults are intentionally fixed in v0.1.
  void options;
  if (!(await lstat(root)).isDirectory()) throw new Error('Scan path must be a directory');
  let ignoreText = '';
  try {
    // Never follow a symlink, including the root ignore file.
    if ((await lstat(path.join(root, '.gitignore'))).isFile()) {
      ignoreText = await readFile(path.join(root, '.gitignore'), 'utf8');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const ignores = ignoreText.split(/\r?\n/).map(line => line.trim())
    .filter(line => line && !line.startsWith('#') && !line.startsWith('!'))
    .map(ignorePattern);
  const findings = [];
  let filesScanned = 0;

  async function walk(directory, relativeDirectory = '') {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const file = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
      const isDirectory = entry.isDirectory();
      if (isDirectory && SKIP_DIRECTORIES.has(entry.name)) continue;
      if (ignores.some(({ directoriesOnly, anchored, regex }) =>
        (!directoriesOnly || isDirectory) && regex.test(anchored ? file : entry.name))) continue;
      const fullPath = path.join(directory, entry.name);
      if (isDirectory) {
        await walk(fullPath, file);
      } else if (entry.isFile()) {
        const info = await lstat(fullPath);
        if (!info.isFile() || info.size > MAX_BYTES) continue;
        const buffer = await readFile(fullPath);
        if (buffer.length > MAX_BYTES || buffer.subarray(0, 8000).includes(0)) continue;
        filesScanned++;
        const lines = buffer.toString('utf8').split(/\r\n|\n|\r/);
        for (let index = 0; index < lines.length; index++) {
          const line = lines[index];
          if (line.includes('leakguard:allow')) continue;
          for (const rule of RULES) {
            for (const match of line.matchAll(new RegExp(rule.regex.source, rule.regex.flags))) {
              const value = match[rule.group ?? 0];
              if (rule.id === 'generic-secret'
                && (shannonEntropy(value) < 3.5 || looksLikeReference(value))) continue;
              findings.push({ file, line: index + 1, rule: rule.id, match: mask(value) });
            }
          }
        }
      }
    }
  }

  await walk(root);
  findings.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  return { findings, filesScanned };
}
