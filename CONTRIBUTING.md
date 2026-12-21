# Contributing — P2 Secure Messaging

## Team roles

See [Team and responsibilities](README.md#5-team-and-responsibilities) in the project README.

Both members must be able to explain and defend every committed line during the oral defense.

## Daily workflow

- Commit every day. Target **1–3 small, focused commits per person per day**.
- Each commit must be a real increment: one file group, one function, or one test. No padding.
- Commit from your own machine with your own Git identity:
  - `git config user.name "Your Name"`
  - `git config user.email "your-github-email@users.noreply.github.com"`
- Before starting work:
  - `git switch develop`
  - `git pull`
- Use Conventional Commits: `feat:`, `fix:`, `chore:`, `docs:`, `test:`, `ci:`.
- Stage files explicitly. Never use `git add .`.
- Never commit secrets, private keys, `.env`, `*.db`, `*.pem`, `*.key`, captures, or real personal data.
- If you are blocked, commit a test or documentation increment instead of leaving the day empty.

## Branch and PR rules

- One issue → one branch → one PR.
- Branch names: `m<phase>/<owner><issue>-<slug>`, for example `m0/a3-readme-project`.
- Open PRs against `develop`.
- PR body must include `Closes #<issue-number>`.
- The other member reviews the PR.
- Required before merge: CI green and 1 approval.
- **Merge commits only.** No squash merges, so individual commits remain visible.
- Delete the branch after merge.
- `develop` is merged into `main` at the end of each milestone.

## Choosing the next task

1. Open GitHub Issues.
2. Filter by your owner label and the current milestone, for example:
   - `is:open label:owner:B label:"M0"`
3. Sort by `priority:P0`, then `priority:P1`.
4. Work one issue at a time and close it with a PR.
5. If an issue grows beyond 1–2 days, split it into smaller issues.

## AI use

AI assistants are allowed for understanding, planning, debugging, and scaffolding. All use must be declared in `docs/ai-usage.md` with:

- tool name;
- purpose;
- files or areas affected;
- how the output was verified.

You must be able to explain every line you commit. Never commit AI-generated secrets or keys.

## Security and lab rules

- All attacks run only in the isolated lab: `docker-compose.yml` with an `internal: true` network and no Internet access.
- Never scan, test, or attack systems you do not own or lack written authorization to test.
- Use synthetic users and data only.
- TLS protects transport; E2EE protects message contents. Both are required.
- Replay and ordering protection is enforced on the recipient client.
- Fingerprints must cover both the RSA encryption key and the Ed25519 signing key.
