# Run v01: leakguard v0.1 (zero-dependency secret scanner CLI)

## Goal
A small, genuinely useful open-source CLI: `leakguard [path]` scans a folder for leaked secrets (API keys,
tokens, private keys, passwords) before a git push. Node 20+, ES modules, ZERO dependencies (only `node:` built-ins).

## Rules for this run
- Do not install anything. No `npm install`, `npx`, `pnpm`, `yarn`; no new packages; `package.json` has no
  `dependencies` or `devDependencies`. Only `node:` built-in modules.
- No network calls anywhere in the code or tests.
- No real secrets anywhere. Tests build fake secrets from pieces at runtime (e.g. `'AK' + 'IA' + 'X'.repeat(16)`),
  so no file in the repo contains a literal that matches any rule. README examples must not match any rule either.
- No email addresses, server names, host names, IP addresses, user names or absolute paths in any file.
- Do not commit. Do not touch `AGENTS.md`, `CLAUDE.md`, `PROJECT_STATUS.md`, `.gitignore`, `docs/`.
- Allowed commands: `npm test`, `node bin/leakguard.mjs ...`, `git status`, `git diff`.

## Files (create exactly these; nothing else)
1. `package.json`: `name` "leakguard", `version` "0.1.0", `description` "Zero-dependency scanner that finds leaked
   API keys and passwords in a folder before you push", `"type": "module"`, `"bin": {"leakguard": "bin/leakguard.mjs"}`,
   `"scripts": {"test": "node --test test/"}`, `"engines": {"node": ">=20"}`, `"license": "MIT"`, `"files": ["bin", "src"]`,
   `keywords` ["secrets","security","scanner","git","pre-push","cli"]. No author email.
2. `src/rules.mjs`: exports `RULES` (array of `{ id, description, regex, group? }`) and `shannonEntropy(str)`.
3. `src/scan.mjs`: exports `async function scan(root, options?)` → `{ findings, filesScanned }` and `mask(str)`.
4. `bin/leakguard.mjs`: the CLI (shebang `#!/usr/bin/env node`).
5. `test/scan.test.mjs`: `node:test` + `node:assert/strict` tests.
6. `README.md`: replace the current one-liner (see README section).
7. `LICENSE`: standard MIT text, `Copyright (c) 2026 Nik Krajnc`.

## Behaviour

### Rules (`src/rules.mjs`), ids exact
| id | matches |
|---|---|
| `aws-access-key` | `(AKIA|ASIA)[A-Z0-9]{16}` with a word boundary on both sides |
| `github-token` | `(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}` or `github_pat_[A-Za-z0-9_]{82}` |
| `sk-api-key` | `sk-` (optionally followed by `proj-` or `ant-`) then `[A-Za-z0-9_-]{20,}` (word boundary before `sk`) |
| `slack-token` | `xox[baprs]-[A-Za-z0-9-]{10,}` |
| `private-key` | `-----BEGIN ` + optional words (`[A-Z ]*`) + `PRIVATE KEY-----` |
| `generic-secret` | key name `password|passwd|secret|api_key|apikey|token` (case-insensitive, may be part of a longer identifier such as `DB_PASSWORD` or `client_secret`), optional closing quote, optional spaces, `=` or `:`, optional spaces, optional opening quote `'` or `"` or backtick, then a value of 12+ chars from `[^\s'"\`,;]`. Reported only when `shannonEntropy(value) >= 3.5`. |

- `shannonEntropy(str)`: bits per character over the string's character frequencies (standard formula).
- For `generic-secret` the reported/masked match is the VALUE, not the key name.
- Scan line by line; a line can produce several findings (one per rule match). The private-key header is a finding on its line.

### Walking (`src/scan.mjs`)
- Walk `root` recursively with `node:fs/promises`. Do not follow symlinks (skip them).
- Skip directories named: `.git`, `node_modules`, `.next`, `dist`, `build`, `.venv`, `__pycache__`.
- Skip files larger than 1 MB (1024*1024 bytes) and binary files (contains a NUL byte in the first 8000 bytes).
- Honour the ROOT `.gitignore` only (nested ones ignored), as simple globs:
  blank lines and `#` comments ignored; `!` negation lines ignored; `*` = any chars except `/`, `**` = any chars,
  `?` = one char except `/`; trailing `/` = matches directories only; a pattern with no `/` (other than a trailing one)
  matches the basename at any depth; a pattern containing `/` is anchored to the root (leading `/` stripped).
  A matched directory is not descended into.
- Skip any line containing `leakguard:allow`.
- Finding object: `{ file, line, rule, match }` where `file` is the path relative to `root` with `/` separators,
  `line` is 1-based, `match` is `mask(secret)`.
- `mask(s)`: first 4 chars + `***` (strings of 4 chars or fewer → `***`).
- `filesScanned` = number of text files actually read.
- Findings sorted by file, then line.

### CLI (`bin/leakguard.mjs`)
- `leakguard [path] [--json]`: path defaults to `.`. Missing/non-directory path → message on stderr, exit 2.
- Text output: one line per finding `path:line  rule-id  masked` (two spaces between columns), then a summary:
  `leakguard: N finding(s) in M file(s)` (M = files with findings) or `leakguard: clean (M files scanned)`.
- `--json`: prints only `JSON.stringify({ findings, filesScanned }, null, 2)` to stdout.
- Exit 0 clean, 1 findings, 2 usage error (unknown flag, more than one path, bad path).
- `--help` / `-h`: usage text, exit 0. `--version` / `-v`: version from package.json, exit 0.
- `--install-hook [path]`: find the git repo containing `path` (walk up to a folder with a `.git` directory;
  none → stderr message, exit 2). If `.git/hooks/pre-push` already exists → refuse with a stderr message, exit 2,
  file unchanged. Else create `.git/hooks/` if missing and write a POSIX `sh` script that runs
  `node "<absolute path of this bin/leakguard.mjs>" "<repo root>"` and exits with its exit code; mode 0o755;
  print `leakguard: pre-push hook installed`; exit 0. (Absolute path is computed at runtime from
  `import.meta.url`; never hard-code a path.)

## Tests (`test/scan.test.mjs`)
Every test writes into its own temp dir from `fs.mkdtemp(path.join(os.tmpdir(), 'leakguard-'))` and removes it after.
Fake secrets are assembled from pieces at runtime. Required tests:
1. One test per rule id (6), each asserting exactly that rule id is found with the right file, line and masked match.
2. Clean folder (normal code + low-entropy config) → zero findings.
3. `password = "aaaaaaaaaaaaaaaa"` (low entropy) → no finding; a high-entropy 20-char random-looking value → `generic-secret`.
4. A file matched by the root `.gitignore` (e.g. `secret.txt` listed, and a `logs/` directory) → not scanned.
5. A line with a fake secret plus `leakguard:allow` → no finding.
6. A binary file (contains `\0`) with a fake secret and a `node_modules/x.js` with a fake secret → no findings.
7. `mask()` cases.
8. CLI via `node:child_process` `spawnSync(process.execPath, [bin, dir])`: exit 0 on clean dir, exit 1 with a finding,
   exit 2 on a missing path, `--json` parses and has `findings` + `filesScanned`.
9. `--install-hook`: in a temp dir with a `.git/` folder → hook file exists, is executable, contains `leakguard.mjs`;
   second run → exit 2 and file unchanged.

## README.md
Sections: what it is (one paragraph), install/run (`node bin/leakguard.mjs .` from a clone, or `npm link`), usage with
flags and exit codes, rules table (id + what it finds, described in words, no literal example secrets),
`leakguard:allow` marker, `.gitignore` handling, pre-push hook, limits (regex + entropy heuristics; can miss secrets and
give false positives; not a replacement for a full scanner or for rotating a leaked key), licence MIT.
Plain, factual tone. No claims about users, adoption or performance. No badges.

## Done when
- `npm test` passes.
- `node bin/leakguard.mjs .` in the repo root prints `leakguard: clean (...)` and exits 0.
- No file outside the list above was created or changed.

## Verify (binary)
1. `npm test` → exit 0.
2. `node bin/leakguard.mjs .; echo $?` → clean line, `0`.
3. `node bin/leakguard.mjs --json . | node -e "JSON.parse(require('fs').readFileSync(0,'utf8'))"` → exit 0.
4. `node bin/leakguard.mjs nope-missing; echo $?` → `2`.
5. `grep -rn "dependencies" package.json` → nothing.
6. `git status --short` → only the 7 files listed (plus nothing else).

## Do not
- Add dependencies, network calls, telemetry, config files, CI files, or extra features (no `--fix`, no baseline file).
- Write literal secrets that match a rule into any file.
- Edit `.gitignore`, `AGENTS.md`, `CLAUDE.md`, `PROJECT_STATUS.md` or anything under `docs/`.

## Boundaries
Only: `package.json`, `src/rules.mjs`, `src/scan.mjs`, `bin/leakguard.mjs`, `test/scan.test.mjs`, `README.md`, `LICENSE`.

## Report
Write a short summary (what was built, test result, anything unclear) to `opencode-report.md` in the repo root
(it is deleted before commit).
