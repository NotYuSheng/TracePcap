# Contributing to TracePcap

Thanks for contributing! This guide covers workflows that aren't obvious from the
code alone. For architecture and coding conventions (stack, UI components, REST
API rules, the offline requirement), see [`CLAUDE.md`](./CLAUDE.md).

## Pull requests from outside

Contributions are welcome and appreciated. TracePcap handles hostile traffic and sensitive captures,
so every pull request is reviewed closely, however small. Expect questions and requests for changes,
and know that some pull requests will be declined, even when the code works.

- **Fork the repository**, branch from `dev`, and open the PR against `dev`.
- **For anything beyond a small fix, open an issue first**, so you don't spend time on something that
  doesn't fit.
- **Keep it to one change**, and say what it does, why, and how you tested it. Say what you didn't test.
- **Understand everything you submit.** AI-assisted work is fine, but you answer for it.
- **New dependencies, outbound network calls and changes to login, roles or CI** get extra scrutiny.
  The app must keep working fully offline.
- **No need to squash your commits.** They're squashed when the PR is merged.

## Branching

`dev` is the integration branch. `main` is the release branch, and stays the **default** — it is
what a visitor to the repository sees and what a plain `git clone` checks out, so it should show
the released state rather than work in progress.

The cost of that choice is that `gh pr create` and the GitHub UI both default to `main`, which is
**not** where everyday work goes. Pass the base explicitly:

```bash
gh pr create --base dev
```

```
feature/xyz ──PR──> dev ──PR──> main
                     ▲            │
                 everything    releases only
                  lands here   (publishes images)
```

**Everyday work targets `dev`.** Branch from it, open the PR against it with `--base dev`, and
merge when the gates pass. `dev` is expected to be green at all times — it runs the same checks as `main`, so
"integration branch" does not mean "allowed to be broken".

**`main` only ever receives a PR from `dev`,** cut when you want a release. Nothing else merges
into it, and nothing is committed to it directly. That rule is what makes `main` mean something:
if a commit is on `main`, it went through `dev` and a full CI run first.

### Why the split

`main` used to take every merge directly, which meant its history and "the current state of the
work" were the same thing — there was no point at which you could say *this is a version we
stand behind*. Releases publish container images from `main` (`publish-ghcr.yml`), so that
distinction is not academic: whatever is on `main` is what someone can pull.

### What runs where

| | on a PR | on push to `dev` | on push to `main` |
|---|---|---|---|
| lint, contract and vocabulary gates | yes | yes | yes |
| unit, integration and system tests (`test-backend.yml`, `test-frontend.yml`, `system-tests.yml`) | yes, when relevant paths change | — | yes |
| E2E smoke and OpenAPI drift (`e2e.yml`, `api-schema-drift.yml`) | yes, when relevant paths change | — | — |
| arm64 system test (`system-tests-arm64.yml`) | release PRs into `main` only | — | yes |
| version stamp (`app-version.yml`) | — | yes, PR into `dev` | — |
| container publish (`publish-ghcr.yml`) | — | — | yes |

The long test jobs don't re-run on every merge into `dev`. The PR already ran them, and re-running
them on each merge mostly queued them behind the next PR's checks. They run again on the release PR
and on `main`, which still catches two independently green PRs that conflict once combined (#659),
just at release time rather than per merge. To check a risky change on its own, any of them can be
started by hand (`workflow_dispatch`).

Stack builds use a Docker layer cache through `.github/actions/build-stack`, except on release PRs
into `main`, which build from scratch so a cached layer can't hide an upstream package breaking.
That has to happen on the PR: the push to `main` runs alongside the publish, which doesn't wait for it.

The version stamp runs on `dev` deliberately. If its chore PR landed on `main`, `main` would
drift ahead of `dev` and every later release would start from a diverged base. At release time
`dev` and `main` are equal, so stamping from `dev` still records exactly the released commit.

### Why `dev` is a protected branch

The repository has **"Automatically delete head branches"** enabled, which is what keeps merged
feature branches from piling up. A release PR's head branch is `dev` — so the first `dev -> main`
release deleted `dev` on merge. It came back from `main` with nothing lost, because the two are
identical at exactly that moment, but every open PR based on `dev` would have been orphaned.

`dev` is therefore protected with `allow_deletions: false`, matching `main`. GitHub will not
delete a protected branch, so the setting keeps tidying feature branches and cannot touch either
long-lived one.

The `delete-branch-on-close.yml` workflow already treats a 422 as "protected, leave it", so it
needs no exclusion list — the protection is the exclusion list.

### Cutting a release

```bash
gh pr create --base main --head dev --title "release: <summary>"
```

Review the accumulated diff, let CI run, merge. The merge to `main` publishes the images.

Then tag the release on `main`'s merge commit (`gh release create vX.Y.Z --target <sha>`), and
**merge `main` back into `dev`**: branch from `main`, open a PR against `dev`, and merge it with a
**merge commit**, never a squash. The tag sits on `main`'s merge commit, which `dev` doesn't
otherwise contain, so without this `git describe` on `dev` can't reach the new tag and every
later version stamp names the release before it (after v0.3.x, `dev` still stamped
`v0.2.0-601-…`). The PR changes no files; it only brings the tag into `dev`'s history.


## API Contract Workflow

The REST API has a committed contract snapshot at
[`openapi/baseline.json`](./openapi/baseline.json), generated from the live
OpenAPI spec by [`scripts/openapi-snapshot.mjs`](./scripts/openapi-snapshot.mjs).
CI fails any PR whose code produces a spec that differs from the committed
baseline, so the baseline must be regenerated and committed **in the same PR** as
the API change.

### When it applies

Regenerate the baseline whenever you add, change, or remove:

- a controller endpoint (path, method, parameters, status codes), or
- a request/response DTO (fields, types, validation constraints).

### The loop

The script reads the spec from the **running** app, so the stack must be up to
date with your change first:

```bash
scripts/rebuild.sh                # rebuild (one image at a time) & start the stack
# the backend takes a few seconds to boot — wait until it serves the spec
until curl -sf http://localhost:8888/v3/api-docs >/dev/null; do sleep 2; done
node scripts/openapi-snapshot.mjs # regenerate openapi/baseline.json
git add openapi/baseline.json     # commit it alongside your code change
```

(CI does the same readiness wait before running the script.)

### What CI enforces

[`.github/workflows/api-schema-drift.yml`](./.github/workflows/api-schema-drift.yml)
(the **OpenAPI contract snapshot** check) runs on PRs touching `backend/**`, the
snapshot script, the baseline, or the workflow itself. It builds the stack,
regenerates the spec, and fails if `openapi/baseline.json` has uncommitted drift.
If the check fails, run the loop above and commit the result.

### Gotchas

- **Keep controller method names unique.** springdoc derives each operation's
  `operationId` from the Java method name. A duplicate name (e.g. two `update()`
  methods across controllers) silently renames *another* endpoint's
  `operationId` and churns the contract. Prefer descriptive names like
  `updateExternalEvent`.
- **Validation is part of the contract.** Adding `@Valid` on a `@RequestBody`
  plus `@NotNull` / `@NotBlank` on DTO fields surfaces in the spec as `required`
  fields — expected, but it will show up in the baseline diff. (Per the API
  conventions in `CLAUDE.md`, prefer `@Valid` + `GlobalExceptionHandler` over
  hand-built error responses.)

## Shared Concepts

Formatting sizes and durations, plurals, and deciding whether an address is internal each have one owner, listed in the **Shared Concepts** table in [`CLAUDE.md`](./CLAUDE.md#shared-concepts). Three checks run on every PR. The first two are the *Shared concepts have one definition* job; `SharedConceptTest` (ArchUnit) runs with the backend tests in *mvn verify*.

```bash
python3 scripts/check_shared_vocabulary.py   # a concept's literals outside its owner
python3 scripts/check_duplicate_helpers.py   # a concept-named helper defined twice
scripts/mem-guard.sh "SharedConceptTest" && (cd backend && mvn -q test -Dtest=SharedConceptTest)   # a caller going around the entry point
```

`scripts/duplicate_helpers_baseline.txt` lists the duplicates that existed when the check was added. It **may only shrink**: a new duplicate fails, and so does a line for one you've fixed, so delete it in the same PR. Don't regenerate it to make a failure go away (`--print-baseline` is there to check what's left, not to grow it).

## Test Coverage

Both suites report coverage. Neither **gates** on it yet — see
[#659](https://github.com/NotYuSheng/TracePcap/issues/659). The first job is a truthful
baseline; a threshold picked before anyone knows the real number just gets bypassed.

```bash
# Backend — JaCoCo, attached to `verify`
cd backend && mvn -B clean verify
#   HTML: backend/target/site/jacoco/index.html
#   CSV:  backend/target/site/jacoco/jacoco.csv

# Frontend — v8 via vitest
cd frontend && npm run test:coverage
#   HTML: frontend/coverage/index.html
```

CI prints a summary table on every PR (see the run's **Summary** tab) and uploads the full
HTML report as an artifact, retained 14 days. That is deliberately the only place the numbers
live — a figure copied into this file goes stale the moment anyone merges, and one did.

### What is excluded, and why

- **Backend**: the `TracePcapApplication` entry point, plus `**/entity/**` and `**/dto/**`.
  Those are data carriers — including them measures the mapper, not our logic. A
  `lombok.config` sets `lombok.addLombokGeneratedAnnotation = true` so JaCoCo skips
  generated getters/builders/`equals`; without it the figure measures Lombok.
- **Frontend**: `coverage.all = true` is deliberate. It counts every module under `src/`,
  not just the ones a test already imports — otherwise the untested majority of the app is
  simply absent from the report and the number flatters us. Only `src/assets/**` (bundled
  map geometry and icon tables), test scaffolding, and `main.tsx` are excluded.

### Generated API types

`frontend/src/services/api/generated/schema.d.ts` is generated from `openapi/baseline.json`
and **committed**. Regenerate it whenever the baseline changes:

```bash
cd frontend && npm run api:types
```

CI regenerates and diffs it (`test-frontend.yml`, which also triggers on `openapi/**`), so a
stale file fails the build. The generation is deterministic — byte-identical output for the
same baseline.

Use it instead of hand-writing an interface for a payload the backend already defines:

```ts
import type { Schema, ResponseOf } from '@/services/api/contract'

type Conversation = Schema<'ConversationResponse'>
type FilesPage = ResponseOf<'/api/v1/files', 'get'>
```

`endpointPaths.test.ts` proves every frontend URL resolves to a real route; that guards the
**URLs**. `contractConformance.test-d.ts` guards the **shapes** travelling over them — it has
no runtime body and fails by refusing to compile, so it is checked by `npm run typecheck:test`.
Add a case there whenever a frontend interface mirrors a backend DTO.

Note that `src/types/` still contains hand-written interfaces mirroring backend DTOs, several
of which have drifted (fields the backend no longer sends). Migrating each to `Schema<'...'>`
is tracked in #659 — prefer the generated type for anything new or touched.
