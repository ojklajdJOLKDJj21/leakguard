import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { scan, mask } from '../src/scan.mjs';
import { shannonEntropy } from '../src/rules.mjs';

const bin = fileURLToPath(new URL('../bin/leakguard.mjs', import.meta.url));
const aws = () => 'AK' + 'IA' + 'X'.repeat(16);
const highEntropy = () => ['aB3dE6', 'gH9jK2', 'mN5pQ8', 'sT'].join('');

async function fixture(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'leakguard-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function put(dir, file, content) {
  const target = path.join(dir, file);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, content);
}

function cli(dir, ...args) {
  return spawnSync(process.execPath, [bin, ...args, dir], { encoding: 'utf8' });
}

const ruleCases = [
  ['aws-access-key', aws],
  ['github-token', () => 'gh' + 'p_' + 'X'.repeat(36)],
  ['sk-api-key', () => 's' + 'k-proj-' + 'X'.repeat(24)],
  ['slack-token', () => 'xo' + 'xb-' + 'X'.repeat(12)],
  ['private-key', () => '-----BE' + 'GIN RSA ' + 'PRIVATE KEY-----'],
  ['generic-secret', highEntropy],
];

for (const [rule, create] of ruleCases) {
  test(`detects ${rule} with location and masked value`, async t => {
    const dir = await fixture(t);
    const secret = create();
    const line = rule === 'generic-secret' ? `DB_PASSWORD = "${secret}"` : secret;
    await put(dir, 'nested/input.txt', `ordinary text\n${line}\n`);
    const result = await scan(dir);
    assert.deepEqual(result, {
      findings: [{ file: 'nested/input.txt', line: 2, rule, match: mask(secret) }],
      filesScanned: 1,
    });
    assert.ok(!JSON.stringify(result).includes(secret));
  });
}

test('clean code and low-entropy configuration', async t => {
  const dir = await fixture(t);
  await put(dir, 'code.js', 'export const count = 42;\n');
  await put(dir, 'config.txt', 'password = "aaaaaaaaaaaaaaaa"\n');
  assert.deepEqual(await scan(dir), { findings: [], filesScanned: 2 });
});

test('generic assignments apply entropy threshold and report only values', async t => {
  const dir = await fixture(t);
  const value = highEntropy();
  await put(dir, 'config.txt', [
    'password = "aaaaaaaaaaaaaaaa"',
    `"client_secret": "${value}"`,
    `APIKEY = \`${value}\``,
    `\`token\`: \`${value}\``,
  ].join('\n'));
  const result = await scan(dir);
  assert.deepEqual(result.findings.map(f => [f.rule, f.line, f.match]), [
    ['generic-secret', 2, mask(value)],
    ['generic-secret', 3, mask(value)],
    ['generic-secret', 4, mask(value)],
  ]);
  assert.equal(value.length, 20);
  assert.ok(shannonEntropy(value) >= 3.5);
});

test('root ignore file skips files and prunes directories', async t => {
  const dir = await fixture(t);
  await put(dir, '.gitignore', '# comment\n\nsecret.txt\nlogs/\n');
  await put(dir, 'secret.txt', aws());
  await put(dir, 'nested/secret.txt', aws());
  await put(dir, 'logs/deep/input.txt', aws());
  assert.deepEqual(await scan(dir), { findings: [], filesScanned: 1 });
});

test('ignore globs, root anchoring, negations, and nested ignore files', async t => {
  const dir = await fixture(t);
  await put(dir, '.gitignore', '*.skip\ncache?/\n/root.txt\nassets/**\n!keep.txt\n');
  for (const file of ['deep/a.skip', 'cache1/input', 'root.txt', 'assets/deep/input']) {
    await put(dir, file, aws());
  }
  await put(dir, 'deep/.gitignore', 'visible.txt\n');
  for (const file of ['deep/root.txt', 'deep/visible.txt', 'keep.txt', 'cache2']) {
    await put(dir, file, aws());
  }
  const result = await scan(dir);
  assert.deepEqual(result.findings.map(f => f.file), [
    'cache2', 'deep/root.txt', 'deep/visible.txt', 'keep.txt',
  ]);
  assert.equal(result.filesScanned, 6);
});

test('allow marker skips the whole line', async t => {
  const dir = await fixture(t);
  await put(dir, 'input.txt', `${aws()} ${aws()} # leakguard:allow\n`);
  assert.deepEqual(await scan(dir), { findings: [], filesScanned: 1 });
});

test('binary files, oversized files, symlinks, and excluded directories are skipped', async t => {
  const dir = await fixture(t);
  await put(dir, 'binary.dat', Buffer.from(`\0${aws()}`));
  for (const name of ['node_modules', '.git', '.next', 'dist', 'build', '.venv', '__pycache__']) {
    await put(dir, `${name}/x.js`, aws());
  }
  await put(dir, 'large.txt', aws() + ' '.repeat(1024 * 1024));
  await symlink('large.txt', path.join(dir, 'linked.txt'));
  await symlink('node_modules', path.join(dir, 'linked-directory'));
  assert.deepEqual(await scan(dir), { findings: [], filesScanned: 0 });
});

test('size and binary-prefix boundaries', async t => {
  const dir = await fixture(t);
  await put(dir, 'limit.txt', aws() + ' '.repeat(1024 * 1024 - aws().length));
  await put(dir, 'late-nul.txt', ' '.repeat(8000) + '\0\n' + aws());
  const result = await scan(dir);
  assert.equal(result.filesScanned, 2);
  assert.deepEqual(result.findings.map(f => f.file), ['late-nul.txt', 'limit.txt']);
});

test('multiple findings per line and stable file and line ordering', async t => {
  const dir = await fixture(t);
  await put(dir, 'z.txt', aws());
  await put(dir, 'a.txt', `plain\n${aws()} ${aws()}\n${aws()}`);
  const result = await scan(dir);
  assert.deepEqual(result.findings.map(f => [f.file, f.line]), [
    ['a.txt', 2], ['a.txt', 2], ['a.txt', 3], ['z.txt', 1],
  ]);
});

test('rule variants and AWS boundaries', async t => {
  const dir = await fixture(t);
  const values = [
    'AS' + 'IA' + '9'.repeat(16),
    ...['p', 'o', 'u', 's', 'r'].map(prefix => 'gh' + prefix + '_' + 'X'.repeat(36)),
    'github_' + 'pat_' + 'a_'.repeat(41),
    ...['', 'proj-', 'ant-'].map(prefix => 's' + 'k-' + prefix + 'X'.repeat(20)),
    ...['b', 'a', 'p', 'r', 's'].map(prefix => 'xo' + 'x' + prefix + '-' + 'X'.repeat(10)),
    '-----BE' + 'GIN ' + 'PRIVATE KEY-----',
  ];
  await put(dir, 'variants.txt', values.join('\n'));
  await put(dir, 'boundaries.txt', `a${aws()} ${aws()}z`);
  const result = await scan(dir);
  assert.equal(result.findings.length, values.length);
  assert.ok(result.findings.every(f => f.file === 'variants.txt'));
});

test('mask and standard Shannon entropy cases', async t => {
  await fixture(t);
  assert.equal(mask(''), '***');
  assert.equal(mask('abc'), '***');
  assert.equal(mask('abcd'), '***');
  assert.equal(mask('abcde'), 'abcd***');
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaaaaaa'), 0);
  assert.equal(shannonEntropy('aabb'), 1);
  assert.equal(shannonEntropy('abcd'), 2);
});

test('CLI clean, finding, missing path, and JSON results', async t => {
  const dir = await fixture(t);
  let result = cli(dir);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, 'leakguard: clean (0 files scanned)\n');
  await put(dir, 'input.txt', aws());
  result = cli(dir);
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, `input.txt:1  aws-access-key  ${mask(aws())}\nleakguard: 1 finding(s) in 1 file(s)\n`);
  assert.ok(!result.stdout.includes(aws()));
  result = cli(dir, '--json');
  assert.equal(result.status, 1);
  assert.deepEqual(JSON.parse(result.stdout), await scan(dir));
  result = cli(path.join(dir, 'missing'));
  assert.equal(result.status, 2);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /existing directory/);
});

test('CLI help, version, defaults, and invalid arguments', async t => {
  const dir = await fixture(t);
  for (const flag of ['--help', '-h']) {
    const result = cli(dir, flag);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /Usage:/);
  }
  for (const flag of ['--version', '-v']) {
    const result = cli(dir, flag);
    assert.equal(result.status, 0);
    assert.equal(result.stdout, '0.1.0\n');
  }
  for (const args of [['--unknown'], ['extra-path'], ['--install-hook', '--json']]) {
    const result = cli(dir, ...args);
    assert.equal(result.status, 2);
    assert.notEqual(result.stderr, '');
  }
  await put(dir, 'file.txt', 'ordinary text');
  assert.equal(cli(path.join(dir, 'file.txt')).status, 2);
  const result = spawnSync(process.execPath, [bin, '--json'], { cwd: dir, encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout), { findings: [], filesScanned: 1 });
});

test('hook installation, upward discovery, execution, and overwrite refusal', async t => {
  const dir = await fixture(t);
  await mkdir(path.join(dir, '.git'));
  const child = path.join(dir, 'nested space $cash `quoted` "double"');
  await mkdir(child);
  let result = cli(child, '--install-hook');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, 'leakguard: pre-push hook installed\n');
  const hook = path.join(dir, '.git', 'hooks', 'pre-push');
  const content = await readFile(hook, 'utf8');
  assert.match(content, /leakguard\.mjs/);
  assert.equal((await stat(hook)).mode & 0o777, 0o755);
  result = cli(dir, '--install-hook');
  assert.equal(result.status, 2);
  assert.match(result.stderr, /already exists/);
  assert.equal(await readFile(hook, 'utf8'), content);
  let executed = spawnSync(hook, [], { encoding: 'utf8' });
  assert.equal(executed.status, 0, executed.stderr);
  await put(dir, 'input.txt', aws());
  executed = spawnSync(hook, [], { encoding: 'utf8' });
  assert.equal(executed.status, 1, executed.stderr);
});

test('hook installation without a repository fails', async t => {
  const dir = await fixture(t);
  const result = cli(dir, '--install-hook');
  assert.equal(result.status, 2);
  assert.match(result.stderr, /No git repository/);
});

test('generic-secret ignores code references and placeholders', async t => {
  const dir = await fixture(t);
  await put(dir, 'refs.js', [
    'const token = generateRandomToken(32);',
    'const apiKey = process.env.SERVICE_API_KEY;',
    'password: "${DB_PASSWORD}"',
    'secret = config.database.primarySecret',
    'api_key = os.environ["SERVICE_KEY"]',
    `client_secret = "${highEntropy()}"`,
  ].join('\n'));
  const { findings } = await scan(dir);
  assert.deepEqual(findings, [
    { file: 'refs.js', line: 6, rule: 'generic-secret', match: mask(highEntropy()) },
  ]);
});

test('hook installation refuses a .git file instead of using an outer repository', async t => {
  const dir = await fixture(t);
  await mkdir(path.join(dir, '.git', 'hooks'), { recursive: true });
  await put(dir, 'inner/.git', 'gitdir: ../.git/worktrees/inner\n');
  const result = cli(path.join(dir, 'inner'), '--install-hook');
  assert.equal(result.status, 2);
  await assert.rejects(stat(path.join(dir, '.git', 'hooks', 'pre-push')));
});
