# AI Usage Declaration

AI assistants were used during planning, implementation, testing, and documentation. Every team member reviewed the resulting code and documentation and can explain and defend the committed work.

## Tools and purpose

| Tool | Purpose | Areas affected |
|---|---|---|
| Claude | Planning, explanations, and review help | Project plan, issue breakdown, explanations of security and protocol concepts, review suggestions |
| opencode with an AI model | Code and documentation generation | Client and server modules, tests, pull request descriptions, documentation |

AI-generated output was used for:

- the project plan and scaffolding;
- implementation of the client and server modules;
- tests;
- pull request descriptions;
- documentation.

All AI-assisted output was reviewed by the team before integration. No AI-generated secrets, credentials, passwords, or private keys were committed.

## Verification

AI-assisted changes were checked with the test suite (`pytest`) and Ruff (`ruff check .` and `ruff format --check .`). GitHub Actions CI ran linting and tests on pushes and pull requests, and pull requests were reviewed by the other team member before merge. Every member reviewed the committed code and can explain it during the oral defense.
