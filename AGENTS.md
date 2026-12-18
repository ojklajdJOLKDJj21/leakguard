# Rules for coding agents

1. Packages are frozen: never run `npm install`, `npx`, `pnpm`, `yarn` or anything that downloads and runs code. If something seems to need a new package, stop and say so in your summary; the owner approves every package.
2. Secrets: never read, create or print `.env*` files, API keys or tokens.
3. Don't commit; leave changes uncommitted for review.
4. Allowed commands: the project's own test and build scripts, `git status`, `git diff`. Do not start long-running servers.
5. No fake functionality: no sample data shown as real, no buttons that pretend to work.
