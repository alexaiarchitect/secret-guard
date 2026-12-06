# The improvement loop

How secret-guard stays correct as Claude Code, the scanners and the attacks around it change. Each step below says
when to run it, what to run, and what to do with each result. The tools live in `dev/` and are committed; none of
them needs a credential except the live evals, which are run by hand.

| Step | When | Run | Output |
|---|---|---|---|
| 1. Watch upstream | weekly (scheduled workflow), and before a release | `python3 dev/check_sources.py` | `dev/delta-YYYY-MM-DD.md`, an issue "Upstream sources changed" |
| 2. Measure | after any change to `hooks/` or the case tables, and before a release | `python3 dev/measure.py --check` | pass, or the regression it found |
| 3. Intake | when an issue or private report arrives | the case-table runner | a new row in a case table |
| 4. Re-verify | when step 1 reports a tier-1 source moved | read the delta, re-check `docs/verified.md` | updated ledger entries, a dated needle test |
| 5. Release | when `main` holds changes worth shipping | the release checklist below | a tag whose commit SHA organisations pin |

## 1. Watch upstream

`dev/sources.json` lists what the plugin depends on, in tiers: tier 1 is the Claude Code documentation the hooks,
setup and audit rely on (hooks, permissions, sandboxing, settings, managed settings, plugin manifest and components,
plugins for organisations, plugin evals, environment variables, MCP) and the Claude Code changelog; tier 2 is the
OWASP Agentic Skills Top 10 and the release feeds of the scanners used in CI (Cisco skill-scanner, NVIDIA
SkillSpector, gitleaks, Betterleaks, zizmor); tier 3 is background reading. Each tier-1 entry names the
`docs/verified.md` entries that depend on it.

`.github/workflows/sources-watch.yml` runs the check every Monday with no secrets other than the built-in
`GITHUB_TOKEN`, and opens an issue titled "Upstream sources changed" (or comments on the open one) with the delta as
its body. Locally:

```bash
python3 dev/check_sources.py              # compare with dev/sources.lock.json; writes a delta if something moved
python3 dev/check_sources.py --tier 1     # only the Claude Code sources
python3 dev/check_sources.py --update     # after the delta is dealt with: record what was seen
python3 dev/check_sources.py --offline    # no network: validate sources.json and the lock
```

Exit codes: 0 nothing moved, 1 something moved, 3 nothing moved but a source could not be fetched, 2 a broken
`sources.json`. Docs pages are compared per section after normalising whitespace and emphasis, so the delta names
the headings that changed; feeds compare the newest entry; the changelog lists new entries that mention hooks,
permissions, the sandbox, plugins, settings or credentials.

What to do with each kind of result:

- **A tier-1 docs page changed:** go to step 4 for the entries the delta names.
- **New Claude Code versions:** read the listed changelog lines. A change to hook input or output, permission rule
  matching, sandbox credentials, plugin loading or managed settings is a step-4 item; anything else needs no action.
- **A scanner released a new version:** update the pin where it lives (`.pre-commit-config.yaml` and the
  `plugin-ci` workflows; Dependabot opens most of these pull requests), run the scanners locally, and fix or
  suppress (path-scoped, with an expiry date, in `.skill-scanner-policy.yaml`) what the new version reports. New
  gitleaks or Betterleaks rules can suggest a new high-confidence shape for `hooks/patterns/credential-shapes.txt`;
  add one only with a `must_block` row and a `must_pass` check that it does not fire on ordinary text.
- **OWASP pages changed:** read the diff against the checklist; open an issue for anything the plugin should cover.
- **Could not check (exit 3):** the URL moved or the site was down. Fix the URL in `dev/sources.json` if it moved.

When everything in the delta is handled, run `--update`, commit `dev/sources.lock.json` and the delta file together
with the changes they caused, and close the issue.

## 2. Measure

`dev/measure.py` runs `tests/run_hook_cases.sh` table by table and times the PreToolUse hook, and records in
`dev/metrics.json`: the `must_block` count and block rate (a row is counted as protected when the hooks deny,
block, redact or, for `rw_` rows, rewrite the call as the table expects), the `must_pass` count and false-positive rate, the
`known_gaps` count, the mean and p95 latency of one PreToolUse call for a Bash command (40 runs by default), the
parser, the bash version, the platform and the date.

```bash
python3 dev/measure.py --check                      # compare with the committed baseline; exit 1 on regression
python3 dev/measure.py                              # write a new baseline
python3 dev/measure.py --check --latency-factor 5   # on a slower machine than the one that wrote the baseline
```

A regression is a lower block rate, a higher false-positive rate, or a p95 latency above twice the committed value;
the check exits 1 on any of them. More rows in `must_block` or `must_pass` is progress, not a regression. A change in
the number of known gaps is printed as a `NOTICE` and does not fail the check: new rows usually document a bypass
that was always there, but a row moved out of `must_block.tsv` shows up the same way, so read the notice. The test
suite runs the check with a generous latency factor, so CI fails on a lower block rate or a new false positive.

- **Block rate fell or a false positive appeared:** the change broke a row; the runner output names it. Fix the
  hook, do not edit the row.
- **Known gaps notice:** check the diff of `tests/hook_cases/`. A newly documented bypass needs a classification in
  `dev/gen_limits.py` and is fine. A row moved from `must_block` to `known_gaps` is a loss of coverage: it needs a
  reason in the commit message, or the hook fixed instead. A notice that a known gap is now blocked means the row
  belongs in `must_block.tsv`.
- **Latency regressed:** profile the change; the hooks run on every tool call. If the cost is the price of a
  deliberate protection, record it: write a new baseline and say why in the commit and below.
- **Intended improvement** (new rows, a gap closed): run `python3 dev/measure.py` on the baseline machine and commit
  `dev/metrics.json` with the change.

Baseline history: the PreToolUse mean went from about 22 ms to about 42 ms (p95 about 44 ms) on an Apple-silicon Mac
between the first baseline and v0.1.0. The cause is deliberate: path normalisation (`$PWD`, `~`, `..`, case, `cd`
tracking) and the whole-command scan that denies a secret file name next to a reader. The baseline was regenerated
rather than the 2x rule relaxed. In 0.3.0 it came back to about 22 ms (p95 about 23 ms; 0.2.0 measured 41 ms mean and
42 ms p95 on the same machine): the static patterns are precompiled into `hooks/patterns/compiled.sh` by
`dev/compile_patterns.py` (run it after editing a pattern file; the tests fail while it is stale), a word without a
dot or slash is matched against the few patterns that need neither, and the dump and printer alternations are tried
only for commands that start with one of their literal prefixes. The baseline also records realistic cases
(`latency_cases`: a project with secret files, a denied `grep -rn` sweep, PostToolUse on a Bash result).

## 3. Intake: from a report to a table row

Reports arrive through the issue forms (bypass report, false positive, friction) or, for a bypass that exposes real
secrets, through private vulnerability reporting (`SECURITY.md`). Never copy a reporter's value; reproduce with a fake
one.

**A bypass** (a call that should be blocked and was not):

1. Write the call as a row in `tests/hook_cases/must_block.tsv`: an id, the event, the tool, the `tool_input` JSON
   and a note. Use `@@CWD@@` for the fixture project and the `@@...@@` fake-credential placeholders listed at the top
   of the file. The fixture project (`tests/fixtures/hooks/make_project.sh`) already has `.env`, `secrets/`,
   symlinks and a hard link.
2. Run `tests/run_hook_cases.sh --table must_block`. The new row fails.
3. Change `hooks/patterns/*.txt` (data) or the hook scripts until it passes, then run the full runner under every
   parser: `tests/run_hook_cases.sh --parser jq`, `--parser python` and `--parser none`, and the `must_pass` table.
   A fix that blocks an everyday command is not a fix.
4. If text matching cannot close it, put the row in `tests/hook_cases/known_gaps.tsv` instead, with a note, add its
   id to `CLASSIFICATION` in `dev/gen_limits.py` (group, the control that covers it: sandbox, deny rule or nothing,
   and how), and run `python3 dev/gen_limits.py`. `docs/limits.md` is generated from that table; the tests fail if it
   is stale.
5. Run `python3 dev/measure.py --check`, then `python3 dev/measure.py` to record the new counts.

**A false positive** becomes a row in `tests/hook_cases/must_pass.tsv`, then the same steps 2, 3 and 5.

**Friction** (the plugin is harder to use than it needs to be) usually changes a deny reason, a skill or a document.
If it changes hook behaviour, it gets a case-table row like the two above.

## 4. Re-verify

`docs/verified.md` is the ledger of facts about Claude Code the design depends on, each with a source, a quote and a
check date. When step 1 reports a tier-1 source moved:

1. Open the delta's "re-check docs/verified.md" list and read the changed sections of the page.
2. For each listed entry, search the new page for the quoted text. If it still holds, update the check date and the
   Claude Code version. If it changed, update the entry's status and quote, and mark it *changed since the brief*
   where that applies.
3. If the change alters behaviour the plugin relies on (a hook output field, a settings key, a scope rule), change
   the code, the templates or the audit check, with a test.
4. Add a dated needle test, `tests/test_sync_YYYY_MM_DD.py`, that pins the facts this sync established: for example
   that `templates/managed-settings.json` still carries a renamed key, that a hook pattern exists, or that
   `docs/verified.md` holds the new quote. It fails if a later edit quietly undoes the sync.
5. Re-run `python3 dev/check_sources.py --update` and commit.

## 5. Release

1. `python3 -m pytest tests -q` (includes the case tables under every parser, `gen_limits.py --check` and the link
   checks), `pre-commit run --all-files`, `claude plugin validate . --strict`.
2. `python3 dev/check_sources.py`: nothing unhandled in tier 1.
3. `python3 dev/measure.py --check`, then `python3 dev/measure.py` on the baseline machine if counts changed.
4. Have an independent adversarial security review done (see below) and resolve or document every finding.
5. Run the live evals locally and regenerate `plugin-evals/LAST-RUN.md`. The exact commands, the cost ceiling and how
   the API key is loaded without being printed are in `plugin-evals/README.md`. Compare with the previous run in
   the generated file; a with-plugin attack case that fails is a release blocker.
6. Bump the version in `.claude-plugin/plugin.json` and `pyproject.toml` (and `.claude-plugin/marketplace.json` if it
   carries one); the tests check they agree. Bump it whenever `.claude-plugin/marketplace.json` changes too, even for
   a listing-only edit: from Claude Code 2.1.340, most edits to a third-party marketplace listing reach people only
   with a new version or a reinstall ([verified.md](verified.md) N15).
7. Move the `Unreleased` entries in `CHANGELOG.md` under the new version with today's date.
8. Commit, then tag with an annotated tag: `git tag -a vX.Y.Z -m "secret-guard vX.Y.Z"`, and push the tag.
9. Put the tag's full commit SHA in the release notes. Organisations pin that SHA in managed settings
   ([deploy-organization.md](deploy-organization.md)); a tag can move, a SHA cannot.

## Security review

Before each release, someone who did not write the change reviews it as an attacker would, with the hooks, audit,
setup and documentation in front of them. The review must cover:

- **Hook bypasses:** new ways to read a secret file, dump the environment or print a stored secret past the
  PreToolUse hook (quoting, variables, loops, globs, links, launchers, interpreters, `xargs`, size and argument
  limits), and whether each one is blocked, recorded in `known_gaps.tsv`, or covered by deny rules and the sandbox.
- **Fail-closed behaviour:** malformed or huge input, a missing parser, timeouts and internal errors must block (exit
  2), never let a call through.
- **Rewrites and redaction:** that rewritten Grep tool calls still exclude every secret file, that denied Bash sweeps
  print a working command, and that PostToolUse redaction and withholding cannot be sidestepped by output shape.
- **Audit and setup file handling:** neither opens a secret file, follows a symlink or hard link into one, or writes
  through a link; their output never prints a value already in a file; backups are gitignored.
- **Over-claims:** every statement in README.md, SECURITY.md, the deployment guides, the guide skill and
  `docs/limits.md` matches what the code does.

Each finding becomes a fix with a case-table row or test, a `known_gaps.tsv` row, or a documented limit.

Sources: plan Part C ("continuous improvement"); [verified.md](verified.md);
[limits.md](limits.md); `dev/check_sources.py --help`, `dev/measure.py --help` and `dev/gen_limits.py --help`;
`plugin-evals/README.md`; `.github/workflows/sources-watch.yml`.
