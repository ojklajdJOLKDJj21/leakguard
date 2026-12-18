# leakguard

Leakguard is a zero-dependency CLI that scans a folder for leaked API keys, tokens,
private key headers, and high-entropy password assignments before you push. It
uses only Node built-ins, runs locally, and makes no network requests. Node 20 or
newer is required. Findings show a four-character prefix followed by masking.

## Install and run

From a clone:

```sh
node bin/leakguard.mjs .
```

Or run `npm link` in the clone, then use `leakguard`.

## Usage

```sh
leakguard [path] [--json]
leakguard --install-hook [path]
leakguard --help
leakguard --version
```

The path defaults to the current directory. `--json` prints only a JSON object
with `findings` and `filesScanned`. Text output lists relative file paths, line
numbers, rule IDs, and masked values, followed by a summary. `-h` and `-v` are
short forms for help and version.

Exit codes: **0** for a clean scan, help, version, or successful hook installation;
**1** for findings; **2** for invalid arguments, inaccessible paths, or hook errors.

## Rules

| ID | What it finds |
| --- | --- |
| `aws-access-key` | AWS access key identifiers with standard prefixes and length |
| `github-token` | GitHub classic and fine-grained tokens |
| `sk-api-key` | API keys with the sk prefix, including project and Anthropic variants |
| `slack-token` | Slack tokens with supported token prefixes |
| `private-key` | Private key opening headers, including algorithm-specific headers |
| `generic-secret` | Password, passwd, secret, api_key, apikey, or token assignments with values of at least twelve characters and entropy of at least 3.5 bits per character |

Generic assignment names are case-insensitive and may be part of a longer
identifier. Generic findings report the value rather than the assignment name. Values that look like code or placeholders (environment lookups, function calls, `${VAR}`-style variables, dotted references) are skipped.

## Allow marker

Any line containing `leakguard:allow` is skipped entirely. Add this marker to a
reviewed false-positive line to suppress all findings on that line.

## Ignore handling

Only the root `.gitignore` is used. Blank lines, comments beginning with `#`, and
negation lines beginning with `!` are ignored. Simple globs support `*` (characters
except a slash), `**` (any characters), and `?` (one character except a slash).
Trailing slashes restrict matches to directories. Basename patterns match at any
depth; patterns containing a slash are rooted at the scan directory, with a
leading slash removed. Ignored directories are not traversed. Nested ignore
files do not add rules.

The scanner also skips symlinks, files larger than one mebibyte, files containing
a NUL byte in their first 8000 bytes, and directories named `.git`, `node_modules`,
`.next`, `dist`, `build`, `.venv`, or `__pycache__`.

## Pre-push hook

```sh
leakguard --install-hook .
```

The command searches upward for a directory containing a `.git` directory and
creates an executable POSIX shell pre-push hook. The hook runs this CLI using
Node, scans the repository root, and propagates its exit code. Node must be on
the shell search path. Existing hooks are never overwritten. The generated hook
uses runtime-resolved locations; reinstall it if the clone or CLI moves. Git
worktrees using a `.git` file are not supported.

## Limits

Regex and entropy heuristics can miss secrets and give false positives. Only
eligible text files on disk are scanned, not git history. This tool is not a
replacement for a full scanner or for rotating a leaked key.

## Licence

MIT. See `LICENSE`.
