# secret-leak-scan

[![test](https://github.com/atlasworkingdev/secret-leak-scan/actions/workflows/test.yml/badge.svg)](https://github.com/atlasworkingdev/secret-leak-scan/actions/workflows/test.yml)
![node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![dependencies](https://img.shields.io/badge/dependencies-0-blue)
[![license](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

**Find the API keys your app is leaking: in the code, in the frontend bundle, in `.env` files and in git history.**

AI app builders make it easy to paste a Stripe or OpenAI key straight into a component, or to name a variable `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` and ship your admin key to every visitor. `secret-leak-scan` finds those before someone else does.

![secret-leak-scan output](docs/screenshot.png)

## What it finds

**Keys, by provider format**

| Detector | Severity |
| --- | --- |
| Stripe live secret / restricted key (`sk_live_`, `rk_live_`) | high |
| Stripe webhook signing secret (`whsec_`) | high |
| Stripe test secret key (`sk_test_`) | medium |
| Supabase `service_role` key (JWT decoded, the public anon key is ignored) and `sb_secret_` keys | high |
| OpenAI, Anthropic | high |
| AWS access key ID, GitHub token, Slack token, SendGrid, Resend | high |
| Private keys (`-----BEGIN ... PRIVATE KEY-----`) | high |
| Database URLs with a real password (local and placeholder ones are ignored) | high |
| Google API key (often public for Firebase, flagged so you restrict it) | medium |

**Where they are**

- **Frontend files** (`'use client'`, `components/`, `public/`, `.vue`, `.svelte`, `.html`): reported as readable by anyone who opens your site.
- **Browser-exposed variables**: `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`... combined with `SECRET`, `SERVICE_ROLE`, `PRIVATE`, `PASSWORD`. Bundlers inline those into the JavaScript sent to visitors.
- **`.env` files** committed to git (high) or not covered by `.gitignore` (medium). `.env.example` is ignored.
- **Git history** with `--history`: keys you deleted from the code but that are still in an old commit.

Secrets are always masked in the output, JSON included.

## Installation

Zero dependencies. Requires Node.js 18 or newer (and `git` for `--history`).

```bash
npx github:atlasworkingdev/secret-leak-scan
```

Or clone it:

```bash
git clone https://github.com/atlasworkingdev/secret-leak-scan.git
node secret-leak-scan/bin/secret-leak-scan.js path/to/your/app
```

## Usage

```bash
# scan the current folder
npx github:atlasworkingdev/secret-leak-scan

# include every commit of the repository
npx github:atlasworkingdev/secret-leak-scan --history

# JSON output, never fail
npx github:atlasworkingdev/secret-leak-scan --json --fail-on none
```

| Option | Description |
| --- | --- |
| `--history` | Also scan all commits (`git log -p --all`) |
| `--json` | JSON output, secrets masked |
| `--fail-on <level>` | Exit 1 at this level or above: `high` (default), `medium`, `low`, `none` |
| `-h, --help` | Show help |

Exit codes: `0` nothing blocking, `1` secrets found, `2` usage error.

To silence a known false positive, add `secret-leak-scan:ignore` in a comment on that line.

## Found a key? Do this, in this order

1. **Revoke or roll it** in the provider's dashboard (Stripe, Supabase, OpenAI...). Deleting the line is not enough: the old value stays in git history and in any deployed bundle.
2. Put the new key in a **server-side** environment variable (no public prefix) and use it only in API routes, server actions or edge functions.
3. Add `.env*` and `!.env.example` to `.gitignore`.
4. If the key was in a public repo, assume it was copied. Bots scan GitHub for new keys within minutes.

## Use it in CI

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0 # needed for --history
- uses: actions/setup-node@v4
  with:
    node-version: 20
- run: npx -y github:atlasworkingdev/secret-leak-scan --history
```

## Limits

Detection relies on the documented key formats of each provider, kept strict to avoid noise. Generic passwords such as `password = "hunter2"` are not reported, and neither are keys split or encoded in the code. Built files in ignored folders (`dist`, `.next`) are skipped; scan your deployed bundle separately if needed. For organisation-wide scanning, look at dedicated tools such as gitleaks or GitHub secret scanning: this one is meant to be a quick, readable check for a single app.

## Development

```bash
npm test
```

The test suite builds a throwaway git repository with fake keys at runtime, so this repository never contains anything that looks like a real secret.

## Need a hand?

If the scan finds something and you would rather have it cleaned up for you, reach out on X: [@rivesandev](https://x.com/rivesandev).

## License

[MIT](LICENSE)
