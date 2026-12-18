#!/usr/bin/env node
import { chmod, lstat, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/scan.mjs';

const usage = `Usage: leakguard [path] [--json]
       leakguard --install-hook [path]

  --json          Print JSON results
  --install-hook  Install a git pre-push hook
  --help, -h      Show help
  --version, -v   Show version

Exit codes: 0 clean or successful command, 1 findings, 2 usage or scan error`;

function shellQuote(value) {
  return `"${value.replace(/[\\"$`]/g, '\\$&')}"`;
}

async function installHook(target) {
  let root = path.resolve(target);
  while (true) {
    let gitEntry = null;
    try {
      gitEntry = await lstat(path.join(root, '.git'));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    if (gitEntry?.isDirectory()) break;
    // A .git file means a worktree or submodule; never fall through to an outer repository.
    if (gitEntry) throw new Error('Git worktrees and submodules are not supported by --install-hook yet');
    const parent = path.dirname(root);
    if (parent === root) throw new Error('No git repository found');
    root = parent;
  }
  const hooks = path.join(root, '.git', 'hooks');
  await mkdir(hooks, { recursive: true });
  const hook = path.join(hooks, 'pre-push');
  const bin = fileURLToPath(import.meta.url);
  const script = `#!/bin/sh\nnode ${shellQuote(bin)} ${shellQuote(root)}\nexit $?\n`;
  try {
    await writeFile(hook, script, { flag: 'wx', mode: 0o755 });
  } catch (error) {
    if (error.code === 'EEXIST') throw new Error('Pre-push hook already exists; refusing to overwrite');
    throw error;
  }
  await chmod(hook, 0o755);
  console.log('leakguard: pre-push hook installed');
}

async function main() {
  const args = process.argv.slice(2);
  const paths = [];
  const flags = new Set();
  for (const arg of args) {
    if (arg.startsWith('-')) {
      if (!['--json', '--install-hook', '--help', '-h', '--version', '-v'].includes(arg)) {
        throw new Error('Unknown flag; use --help');
      }
      flags.add(arg);
    } else paths.push(arg);
  }
  if (paths.length > 1) throw new Error('Expected at most one path');
  if (flags.has('--help') || flags.has('-h')) {
    console.log(usage);
    return;
  }
  if (flags.has('--version') || flags.has('-v')) {
    const metadata = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
    console.log(metadata.version);
    return;
  }
  const target = paths[0] ?? '.';
  try {
    if (!(await lstat(target)).isDirectory()) throw new Error();
  } catch {
    throw new Error('Path must be an existing directory');
  }
  if (flags.has('--install-hook')) {
    if (flags.has('--json')) throw new Error('--json cannot be combined with --install-hook');
    await installHook(target);
    return;
  }
  const result = await scan(target);
  if (flags.has('--json')) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const finding of result.findings) {
      console.log(`${finding.file}:${finding.line}  ${finding.rule}  ${finding.match}`);
    }
    const count = result.findings.length;
    const files = new Set(result.findings.map(finding => finding.file)).size;
    console.log(count
      ? `leakguard: ${count} finding(s) in ${files} file(s)`
      : `leakguard: clean (${result.filesScanned} files scanned)`);
  }
  process.exitCode = result.findings.length ? 1 : 0;
}

try {
  await main();
} catch (error) {
  // Filesystem errors can contain sensitive paths; keep those diagnostics generic.
  console.error(`leakguard: ${error.code ? 'Unable to access scan or hook files' : error.message}`);
  process.exitCode = 2;
}
