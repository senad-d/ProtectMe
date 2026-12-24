# Working on ProtectMe

## Purpose

ProtectMe adds network access guardrails to terminal coding sessions. It helps developers control which destinations their sessions can reach and review blocked attempts.

## Commands

Run these from the repository root. See the [project model](.mission/project.yaml) for supported versions and check coverage.

| Task | Command |
| --- | --- |
| Install from the lockfile | `npm ci --ignore-scripts` |
| Run the full test suite | `npm run test` |
| Run one test file | `node --test test/host-matcher.test.mjs` |
| Lint | `npm run lint` |
| Start an interactive development session | `npm run dev` |

## Layout

- `.github/` — automation and contribution templates.
- `.githooks/` — local commit checks.
- `.mission/` — project model.
- `dev-shims/` — development-only compatibility stub.
- `docs/` — implementation guides and manual validation.
- `img/` — demonstration assets.
- `scripts/` — formatting, coverage, package checks and release helpers.
- `specs/` — design decisions, implementation guidelines and task history.
- `src/` — extension implementation.
- `test/` — automated tests.

## Rules

- Follow the [module ownership guide](docs/STRUCTURE.md#module-ownership) when deciding where new logic belongs.
- Let npm update `package-lock.json`; do not edit lockfile entries by hand.
- Use [`.gitignore`](.gitignore) to identify local environment files, private session state and generated outputs. Keep real credentials out of examples and fixtures.
- If a path-default test fails only in a linked worktree, rerun it in a standalone checkout before changing the assertion.

## Documents

- [README](README.md) — installation, everyday use and configuration.
- [Contributing](CONTRIBUTING.md) — setup and expectations for submitting a change.
- [Project model](.mission/project.yaml) — paths and ownership for each part of the repository.
- [Project brief](docs/PROJECT_DEFINITION_BRIEF.md) — original use cases and non-goals.
- [Security policy](SECURITY.md) — trust boundaries and private vulnerability reporting.
- [Code of conduct](CODE_OF_CONDUCT.md) — community expectations and reporting.
- [Changelog](CHANGELOG.md) — user-visible changes by release.
- [Structure guide](docs/STRUCTURE.md) — module boundaries and runtime responsibilities.
- [Architecture decisions](specs/spec-protectme-architecture.md#architecture-decisions) — design rationale; check current behavior against the code.
- [Implementation guidelines](specs/spec-protectme-guidelines.md) — conventions for configuration, policy and testing.
- [Implementation tasks](specs/spec-protectme-tasks.md) — original checklist and rationale for each task.
- [TUI design standard](docs/configuration-tui-design-standard.md) — consult before changing the settings panel.
- [Manual smoke test](docs/manual-smoke-test.md) — steps for exercising the panel and approval prompts.
- [pi-mission plan](docs/pi-mission-plan.md) — changes pi-mission needs to use ProtectMe 0.4.0. Not part of the npm package.
