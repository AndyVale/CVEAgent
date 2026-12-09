# Coding-agent notes

## Optional NVD weakness context

The CLI flag `--no-cwe` removes the NVD assignment fields before investigation and skips catalogue resolution. Disabled runs have a distinct SQLite settings fingerprint. Full offline suite: 461 passed, three existing hybrid fixture failures.

## Source fetch rate limits

HTTP 429 fetches wait 5–60 seconds between attempts and log the delay. Retry-After values above 60 seconds end the fetch. Offline suite: 460 passed, three existing hybrid fixture failures.

## Active benchmark

Use the hybrid fixture for the Gemini 50k, 100k and 200k comparison. The security-task fixture has been retired. Earlier entries about it are historical.

## LLM credential failover

- A comma-separated API_KEYS environment variable enables ordered failover. The local Gemini debugger accepts the list through its masked input. Request pacing is shared across keys. Offline tests cover authentication failure, rate limiting, service unavailability and credential reuse.

## Batch retries for transient API failures

- CLI flag `--retry-api-failures` enables deferred retry rounds and is enabled in the local Gemini debugger launch. Pending positions retain their error in SQLite. Process restarts start a new run.
- Tested repeated 503s, pending-row persistence, input order, a partial result and a terminal error in the same batch. Full offline suite: 452 passed, three known hybrid fixture failures.

## Tavily retry handling

- Raised web retries to five. Permanent request errors fail immediately. Authentication and quota errors suppress subsequent live searches for the provider instance. Search warnings include HTTP status and retry timing.
- The archived three-run database contained 215 search quota failures, one HTTP 403 and three duplicate tool calls. At inspection the replacement database contained twelve successful searches and no search errors.
- Offline suite: 451 passed, three known hybrid fixture failures. The 11 Tavily adapter tests passed.

## Capability research pilot (2026-12-03)

- Give vulnerability mechanisms and documented capabilities equal priority at research time.
  Preserve affected resources, boundaries and preconditions in cited findings. Keep the
  existing finish schema, sufficiency rule and correction budget.
- Pilot comparison uses ten fixed security_tasks cases from the 200k Haiku run. Baseline
  capability TP/FP/FN is 13/10/6 (micro F1 0.619); overall 23/15/7 (0.676).
  Aim for capability micro F1 of at least 0.72 with overall micro F1 at least 46/68.
  Evaluate partial and failed cases.
- Verified direct request differences against HEAD before updating only the intentional
  prompt/tool text hashes. Recorded decisions, schemas, checkpoints and mock results still
  match. All 71 investigation, integration and architecture tests pass. The full suite has
  three existing hybrid expectation failures, reproduced on unmodified HEAD.

- The historical baseline was captured from the then-current 200k run 2. Its per-CVE
  status, predictions and token usage are preserved in the first entry of the ignored pilot
  results.json. The current security database at that path has a different run 2 (500k).
  Compare the frozen baseline by CVE ID with `.data/capability-pilot-20261203/runs.sqlite3`.
  The ordinary VS Code launch selects the security_tasks taxonomy and its 50-case
  reference. The local pilot settings use a separate database and a 200k budget.
- Fresh pilot runs at the same model, budget and reference (capability TP/FP/FN,
  capability F1, overall F1 and total tokens across ten cases):
  - Baseline: 13/10/6, .619, .676, 1,295,853 tokens (8 classified, 2 partial).
  - Run 1, explicit capability research: 11/9/8, .564, .656, 1,178,477 (9/1).
  - Run 2, additional classifier scope prompt: 12/6/7, .649, .710, 1,226,211 (9/1).
    The experimental prompt patch is stored with the pilot database.
  - Run 3, explicit research and multi-passage recording: 15/12/4, .652, .685,
    948,801 (10/0). The agent used batch recording 17 times. Eight of the twelve
    excess capabilities cited only passages discovered through search, so test giving
    the classifiers the discovery path alongside the quote. Discovery alone does
    not establish whether a claim is first-hand.
  - Run 4, batch recording plus source context for taxonomy decisions: 17/12/2,
    .708, .747, 1,017,629 (9/1). Coverage reached all 92 labels on all ten cases.
    It clears the overall floor and falls short of .72 on capabilities. Two recurring
    sources of excess labels are class-wide effects in secondary reports and outcomes
    from multi-vulnerability incidents. Keep the original taxonomy and reference.
  - Run 5, extra impact guidance when fetching a source: 15/11/4, .667, .722,
    1,138,020 (10/0). The extra guidance is experimental and was not adopted on main.
  - Run 6, reviewing the connection from each proposed effect to the affected product
    at classification time: 17/5/2, .829, .783, 802,202 (10/0). Capability precision
    was 17/22 and recall 17/19. All ten cases had complete coverage. Both pilot targets
    were met. Research was fresh in each run, so the score change cannot be attributed
    solely to classifier wording. Independent validation of this revision is pending.
- Source context groups existing quote IDs by source and supplies the title, discovery
  paths and NVD reference tags. These fields are hints about sourcing, never citable
  evidence. Tight input budgets drop them before dropping existing citation context.
- Full offline suite after run 4: 441 passed, three pre-existing hybrid expectation
  failures. End-to-end metrics by CVE are saved in the ignored pilot results.json.

## Paired security_tasks budget runs (2026-12-03)

- Read the current SQLite database read-only. Runs 1 and 2 have identical CVEs, model,
  taxonomy fingerprint (91ea498d…), and saved settings except for token_budget. Both use
  the 92-node security_tasks taxonomy; the latest hybrid reference edits do not enter this score.
- At 100k vs 200k, classified/partial/failed were 3/44/3 vs 36/12/2. Every partial had a
  token-budget stop. Full 92-label coverage was 46 vs 48; one 100k scan stopped after two labels.
  The five failed attempts had HTTP 429/503 errors before recorded investigation. The runs
  overlapped and failed on different CVEs. Persisted totals across nonfailed cases: 3,663,858
  vs 6,883,634 tokens, including research and classification.
- On the same 50 expected cases, TP/FP/FN were 103/59/77 vs 113/61/67. Micro F1 was
  .602 vs .638. On the 44 CVEs with complete label coverage in both runs, F1 was .627 vs .644
  and seven label sets matched exactly in each. Of 67 missing reference labels at 200k,
  47 were capabilities. The 36 naturally completed cases alone had 46 FP and 46 FN.
- The 200k Log4j findings explicitly cite remote class selection and loading, but the result
  omits UntrustedComponentSelection. The Sophos findings describe Perl evaluation, supporting
  the predicted ServerCodeInterpretation leaf while the reference expects its parent.
  A fixed-evidence classification replay and targeted reference review are more informative
  next experiments than another whole-batch budget increase. No runtime or fixture edits.

## Hybrid reference review (2026-12-02)

Reviewed the seven local label edits against the hybrid definitions. The conclusions below
concern the changed labels. The benchmark and its projected fixtures await a separate edit.

| CVE | Recommended hybrid labels for the disputed entries | Basis |
| --- | --- | --- |
| CVE-2020-14864 | PathTraversal | The [original report](https://www.exploit-db.com/exploits/48964) identifies an unbounded file selection. [Oracle](https://www.oracle.com/security-alerts/cpuoct2020verbose.html) documents exposure and read impact. A separate permission-check defect is unsubstantiated. |
| CVE-2021-30632 | OutOfBoundsWrite, TypeConfusion | The [Chrome CNA](https://www.cve.org/CVERecord?id=CVE-2021-30632) identifies the write. The [Project Zero RCA](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-30632.html) establishes incompatible native object-layout assumptions. |
| CVE-2021-44228 | ExpressionLanguageInjection, SSRF | The [Apache advisory](https://logging.apache.org/security.html#CVE-2021-44228) establishes message-controlled lookup and network destination. The [lookup manual](https://logging.apache.org/log4j/2.x/manual/lookups.html) identifies the dedicated expression evaluator. This mapping includes Log4j's lookup expression grammar within the hybrid definition. |
| CVE-2017-8291 | TypeConfusion, CommandInjection | The [Artifex patch](https://github.com/ArtifexSoftware/ghostpdl/commit/04b37bbce174eed24edec7ad5b920eb93db4d47d) adds native operand type checks. The [CNA record](https://www.cve.org/CVERecord?id=CVE-2017-8291) and [Ghostscript language reference](https://ghostscript.readthedocs.io/en/master/Language.html) document a distinct transition from document data to command text. |
| CVE-2022-3236 | CodeInjection | [ZDI's analysis](https://www.thezdi.com/blog/2022/10/19/cve-2022-3236-sophos-firewall-user-portal-and-web-admin-code-injection) traces request-controlled text to Perl evaluation. This supports the leaf under most_specific. |
| CVE-2026-64849 | SSRF | The [MLflow advisory](https://github.com/mlflow/mlflow/security/advisories/GHSA-7gwp-5pfp-969j) describes destination validation and a deployment with authentication disabled. It establishes no separate principal or operation authorization defect. |
| CVE-2019-19781 | PathTraversal, ServerTemplateInjection | [MDSec's first-hand analysis](https://www.mdsec.co.uk/2020/01/deep-dive-in-to-citrix-adc-remote-code-execution-cve-2019-19781/) documents both the filesystem boundary crossing and interpretation of attacker-controlled Template Toolkit directives. |

An in-memory projection of these recommendations yields nine multilabel hybrid cases. Relative to
the committed projections, label sets change for Ghostscript in flat and for Ghostscript, V8 and
Log4j in hierarchical. Keep source lists and case rationales aligned when adopting the decisions.

## Budget-limited research synthesis (2026-12-02)

- Matched all 50 pasted predictions and statuses to run 1 in the current database. Both
  this Haiku run and the 50-case Gemini baseline (run 1 in the `notsoold` database)
  match the security-task fingerprint. TP/FP/FN moved from 84/37/96 to 100/50/80,
  micro F1 from .558 to .606. Different models prevent causal attribution to code changes.
- All 50 new scans evaluated all 92 labels. Forty investigations stopped for token budget
  with zero findings (39 had web evidence). Five partial predictions matched the reference
  labels, in addition to the one completed exact match. Capabilities account for 60/80
  missing reference labels. Saved evidence for Log4j already describes remote component
  loading, also documented in [Apache's advisory](https://logging.apache.org/security.html#CVE-2021-44228).
- Research now budgets for an evidence-only finish after exploration starts. The last fetch
  is included when it fits with the completion allowance. Citation validation and the
  classification reserve remain in force. A forced close keeps its partial status and
  bounded fallback evidence for classification. No taxonomy or expected-label adjustments.
- Offline reconstruction preserved all recorded quotes for the 40 partial cases. Input-only
  estimates for compact requests without the last fetch ranged from 1,083 to 2,401 tokens
  (median 1,953). Historical per-turn remaining tokens are unavailable. This checks sizing,
  not historical admission or model quality.
- Five synthetic regressions added. Full offline suite: 438 passed, three known unrelated
  hybrid fixture expectation failures. A controlled same-model evaluation with independent
  cases remains outstanding. The four commit snapshots passed 398, 406, 436 and 441 Python
  tests respectively. GUI Node tests passed. Local hybrid annotation edits are outside the series.

## Anthropic schema compatibility (2026-12-02)

- Fixing the direct Anthropic HTTP 400 rejecting numeric schema bounds. Runtime adapter
  removes unsupported numerical/string/array constraints from copies of response/tool schemas
  and retains their requirements in descriptions. Canonical schemas, required fields, enums,
  supported minItems=0/1 and existing Python validators are preserved. Other endpoints unchanged.
- Adaptation happens before request admission, sending and usage accounting. Endpoint matching
  uses the exact api.anthropic.com hostname, not a model name or substring. No dependency added.
- User authorized adjusting local timing: ignored config timeout 120→600 seconds, research
  admission cutoff 300→900 seconds. The latter is an application choice, not an API specification.
- Anthropic docs checked: structured-output constraints/SDK transformations, compatibility
  layer, schema compilation latency and 10-minute SDK timeout guidance. API_KEY is absent
  from this execution environment; no live Anthropic request can be validated here.
- Validation: 112 focused tests passed; full offline Python suite: 433 passed, 3 known
  unrelated hybrid-expectation failures. Diff checks passed. New scanner tests verify valid
  responses and bounded rejection/correction for bad confidence, empty explanations, missing
  evidence and unknown IDs; adapter tests cover both schemas/tools, non-mutation, enum/required
  preservation, exact endpoint scoping and transformed request budget accounting.
- No commit created. Proposed: `fix(runtime): adapt schemas for Anthropic compatibility`.
  Other pending sampling, attribution/routing and fixture changes are preserved.

## Haiku configuration (2026-12-02)

- User requested switching ignored CLI config.toml to Anthropic endpoint and claude-haiku-5-5.
  API_KEY and TAVILY_API_KEY remain environment-only; GUI model/endpoint are not changed.
- Omitted temperature/top_p now become None and are omitted from requests; explicitly set
  values retain validation and request behavior. GUI blank/null handling and TOML persistence
  preserve provider defaults. No provider-specific request extensions or new dependencies.
- Validation: 118 focused Python tests and 7 Node GUI checks passed. Full offline suite:
  415 passed, 3 known failures in unrelated hybrid expectations. Diff checks passed.
  Request-capture tests cover omitted and explicit sampling; GUI defaults round-trip through TOML.
- No live Anthropic call: a valid Anthropic credential must be supplied through API_KEY.
  No commit created. Proposed: `feat(runtime): allow provider-default sampling settings`.
  Existing uncommitted attribution/routing and fixture work was preserved.

## General CVE attribution and routing correction (2026-12-02)

- Both scanners now share evidence preparation. When budget permits, they receive an omitted NVD description and bounded adjacent text for attributing quotes from sources mentioning other CVEs. Only the exact recorded evidence is citable. Research fetches also flag such sources on first display and redisplay.
- After an invalid hierarchy reply, the one correction request enumerates the stable IDs in its active chunk. The common first request, server-side validation and retry ceiling are preserved. Runtime changes use no fixture labels or CVE-specific rules.
- Eight new offline regression cases cover synthetic multi-entry and single-CVE sources, missing provenance, NVD evidence in both scanners, request and total-budget fallback, and the routing retry. The focused run including integration and architecture passed (47 tests). Full suite: 403 passed, three previously documented failures for the independently modified hybrid expectations. No live model evaluation. Generalization remains unmeasured pending a paired run on independently annotated, held-out CVEs.
- Work remains uncommitted at the developer's request.

## Security-task reference and pipeline review (2026-12-01)

- Completed the approved diagnosis in the former security-task saved-run audit, including 50 case judgments, repeat-run differences, evidence locators and prioritized experiments. Only the three fingerprint-compatible runs inside `.data` were scored.
- The full run has 84 TP, 37 FP and 96 FN. Capabilities account for 30 FP and 66 FN. Two proposed source-backed additions (Firefox host identifiers and FreeType renderer execution) yield 85/36/97 at fixed predictions. Six cases remain open on execution specificity or Solr admission semantics. The executable fixture remains the original reference for this review.
- Checked all 50 report rows against the project evaluator and verified both score tables, SQLite integrity and local links. Offline Python suite: 395 passed, three known failures involving the separate hybrid fixture's projections/multilabel counts. All three pass in a temporary copy with only the hybrid expectations restored from HEAD. No live model run. Next step after review is a paired evidence/attribution replay.

## Security-task saved-run audit (2026-12-01)

- Completed diagnosis and proposals only. Compared canonical fingerprint
  `91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0`.
  Main run 1 (50 cases), old DB run 6 (one) and phase-1 run 1 (six) were read directly.
  The earlier failed database was absent; its compatible 50-case scratch extraction was
  reviewed separately. Excluded five incompatible runs. All cohorts use Gemini 3.1 Flash-Lite.
- Main TP/FP/FN 84/37/96, micro-F1 .558, 8 exact; 45 classified, 3 partial, 2 failed.
  Classified-only F1 .592. Forty-six scans evaluated all 92 labels with zero pruned. Two
  malformed root responses evaluated zero. Phase 1 had the same routing error once and a
  separate model quota failure. The earlier failed batch had 35 pre-evidence NVD failures.
- Confirmed three distinct evidence problems: missing primary detail (Roundcube),
  fetched-but-unselected passages (V8, Zerologon, MikroTik), and explicit evidence omitted
  by classification (Log4j, Metro, MLflow). Current handoff also drops recorded passages
  outside retained findings. OFBiz citation repair hit its budget and the ledger reports
  `correction_budget_exceeded`; the public partial result has no stop reason.
- Priority proposals: pinned exhaustive replay, constrained hybrid replies with bounded
  exhaustive recovery, target-bound claim attribution, evidence-handoff repair, and typed
  operational failure metadata. Keep existing NVD pacing and web content rejection.
- Independently adjudicate WebKit generic versus native execution with the same standard
  as Pulse and Cisco ASA CVE-2016-6366. Clarify the Solr interpretation/intake boundary.
  Retain source-backed conditional and attributed outcomes. Compare the same run under
  optional coarse projections before considering merges.
- Read-only DB integrity, taxonomy snapshots, label payload parity and fixture hashes
  checked. Full offline suite: 395 passed, 3 failures in existing hybrid expected-label
  projection and multi-label counts. No live classification, fixture/runtime edits or commit.
  Older scratch extraction: `/private/tmp/cve-runs-audit.json`. Next work depends on review.

## Source rejection phase 1 (2026-11-15)

- Implemented the approved first phase only: provider-neutral typed fetch failures, conservative
  challenge/application-shell checks before extraction/cache, and checks on cache hits. Rejected
  cache entries are removed without immediately refetching; a later CVE may try the URL again.
- HTTP 429/5xx and exhausted timeout/network failures exclude the failed logical origin for the
  current session; other HTTP errors/content failures exclude URLs and known redirect aliases.
  Search filters exclusions; suppressed fetches spend no network/fetch quota. Existing good
  documents remain redisplayable. Context and persisted tool history include structured failures.
- Ignored local config.toml preview is 40,000 characters; document ceiling remains 100,000.
  No prompts, classification response contracts, fixture meanings or dependencies changed.
- Offline checks: 215 focused tests passed (integrations/investigation/cache/application/
  architecture/pipeline). Full suite: 391 passed, 7 pre-existing failures from hybrid parent `h`
  for OutOfBoundsWrite. Frozen refactor contracts and whitespace checks pass.
- One isolated six-CVE live run completed, with original database/cache preserved. Artifacts are
  ignored under `.data/phase1-validation-20261115/`: run.sqlite3 (run 1), execution.log, settings,
  manifest, results, evaluation, and validation-summary.json with per-case baseline comparison.
  Four classified, one failed on Gemini free-tier 15 RPM quota, one partial from invalid router IDs.
  Local LLM minimum interval was 0; no repeated run was attempted. Six-case micro F1 0.524→0.444;
  precision 0.688→0.800 and recall 0.423→0.308. No aggregate improvement is claimed.
- Live CVE-2020-1027 rejected an application shell, bot challenge and rate-limited source; two
  searches across the run filtered excluded results. Original cached Packet Storm/Qualcomm
  responses also fail offline replay checks. Prompts remain a separate next-phase concern.
- Live process loaded the initial phase-1 code. Subsequent small refinements (bad-cache eviction,
  preserving good-document redisplay, conservative short-page detection and 408/425 URL scope)
  are validated deterministically, not by a repeated network run. Failed-case token usage is
  recovered from the sanitized trace; rejected requests may have unreported provider usage.
- Credentials entered the live process through no-echo input, not files/commands; artifact checks
  found no credential prefixes. The helper scripts contain no credential values.
- User authorized the focused commit: `fix(web): reject unusable sources and track exclusions`.
  Existing security-task fixture/docs and hybrid edits stay uncommitted. PDF support is deferred.
- Remaining: review these findings before phase 2 prompt changes or phase 3 omission diagnostics.

## NVD execution failures (2026-11-15)

- User supplied NVD 503/429 tracebacks for CVE-2021-44026 and CVE-2016-9079, plus
  repeated 429 warnings for CVE-2020-7961. Failures occur in NVD initialization before LLM work.
  External service unavailability/throttling is established; exact remote outage cause is unknown.
- Local aggravators: no pacing, 0.2/0.4-second retries, no Retry-After handling, and immediate
  progression to the next CVE after throttling. Implemented process-wide 6.1-second NVD spacing
  including retries, 30-second minimum 429 cooldown, Retry-After seconds/date handling, and shared
  NVD 429/503 cooldown across exhausted attempts/clients. Server waits above 60 seconds fail
  without early retry or long blocking sleep. Permanent errors still fail immediately.
- CWE uses the shared HTTP helper but no NVD gate; its errors now identify the catalogue service.
  No dependencies, runtime prompts, credentials, configuration keys or fixture changes added.
- Validation: focused integrations/application/architecture/pipeline suite passed (107 tests).
  Full offline Python suite: 360 passed, 7 failed, all from existing hybrid taxonomy parent `h`
  for OutOfBoundsWrite (six evaluation tests and one planning test). No tests weakened and no
  unrelated fixtures repaired. `git diff --check` passed; no live NVD/model calls were made.
- Existing user changes in README/notes, hybrid fixture pair, security_tasks and tmp.txt preserved.
  User approved committing the NVD fix on 2026-11-15. Commit:
  `fix(nvd): pace requests and respect rate-limit cooldowns`.
- Remaining external limitations: service outages and throttling from other processes/shared IPs
  cannot be eliminated locally. Failed CVEs need rerunning after recovery; no NVD API-key support
  or persistent NVD response cache was added. Review the unrelated invalid hybrid parent separately.

## Per-label evidence review (completed 2026-11-13)

- User requested a second online review of all 50 security-task CVEs, about three explanation
  lines per case explicitly justifying every label, and removal of unsupported selections.
- Snapshot before this review: `/private/tmp/cveagent-evidence-review-before/`. Definitions,
  hierarchy and application code stay fixed; only reference annotations/report and associated
  documentation will change. Existing hybrid edits and `tmp.txt` are unrelated.
- Reopened vendor/CNA and original technical evidence for every case. Report now has exactly
  three concise explanation bullets per CVE, explicitly connecting every retained ID to a sourced
  fact, with direct source links per bullet. JSON rationales contain the same three explanation lines.
- Corrected five cases: remove ShellSyntaxInjection from CVE-2021-27104 (only OS execution
  established); use InterpretationFailure instead of ShellSyntaxInjection for CVE-2022-40765
  and CVE-2024-12686 (command injection established, shell grammar undisclosed); remove
  NativeProcessExecution from CVE-2022-3236 (launched ELF programs do not establish in-process
  native hijacking); remove OSCommandExecution from CVE-2018-9206 (readable primary disclosure
  establishes PHP execution without an OS-process invocation). Other label sets remain supported.
- Current counts: 50 CVEs, 180 selections, 48 multi-label cases, 49/92 directly selected nodes.
  Refreshed sources, including correcting Trend Micro's bulletin to KA-0012213. Updated both
  READMEs; report records each removal/replacement and relevant exploitation conditions.
- Taxonomy/proposal remain byte-for-byte unchanged; fingerprint remains
  `91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0`.
  No runtime code, tests, original fixture data, persisted state or plot changed.
- Validation: loaders/fingerprint, all 50 IDs/order, 150 evidence-linked bullets, all 180 IDs
  explicitly explained, report/JSON/source/count parity, hierarchy normalization, unchanged hybrid
  bytes, whitespace and diff checks passed. Focused taxonomy/evaluation suite: 30 passed, 6 failed
  on the existing hybrid parent `h` for OutOfBoundsWrite; those unrelated edits were left intact.
  No live agent, exploit execution or network-dependent automated tests were run.
- No required work remains. Proposed commit: `fix(fixtures): audit security-task classification evidence`.
  No commit created; approval remains required by AGENTS.md.

## Readable security-task IDs (completed 2026-11-12)

- Renamed all 92 numbered IDs to semantic PascalCase IDs (13–28 characters), using explicit
  parent references. Audited all 13 families: each parent remains the general case of its children.
  Node order, hierarchy, display names and definition meanings are unchanged; definition edits
  only substitute ID cross-references. The fixture README records the complete old/new mapping.
- Updated the expected JSON, proposal, report and READMEs. Each CVE now displays the plain-language
  meaning beside every selected semantic ID, followed by its existing rationale and sources, so
  users can read the decision without looking up opaque IDs. All 50 cases, 183 selections and
  sources are preserved; 49 cases are multi-label and 49/92 nodes are selected directly.
- Current fingerprint: `91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0`.
  Updated the existing in-chat plot to derive hierarchy from parents and show names first.
  Legacy selection aliases exist only in the visual; application code and persisted history are unchanged.
- Validation passed: bijective ID mapping, exact graph/path/definition projection, parent fallback,
  ancestor suppression, loaders/fingerprint, report/name/source/design parity, and unchanged hybrid
  files versus the turn-start snapshot. Offline JS checks passed navigation, readable selections,
  branch colors, 320px geometry and legacy state restoration. Browser rendering was not inspected.
- Focused taxonomy/evaluation tests: 30 passed, 6 failed because the independently modified hybrid
  taxonomy has invalid parent `h` for `OutOfBoundsWrite`. All 36 pass with committed original fixture
  pairs in a temporary copy. Existing hybrid edits, `tmp.txt`, application code and tests remain untouched.
- No required work remains. Proposed commit for this still-uncommitted fixture unit:
  `feat(fixtures): add readable semantic security-task classifications`. No commit created.

## Security-task ambiguity revision (completed 2026-11-12)

- User approved merging redundant meanings while preserving distinct evidenced facts and allowing
  targeted boundary clarifications. Implemented all six approved groups: M3.3→M3.1, M5.8→M5.3,
  M6.6→M6.5, M7.2/M7.4→M7.1, I1.5→I1.1, I2.2/I2.3→I2.1. Retained IDs/parents are unchanged.
- Current taxonomy: 92 nodes (64 mechanisms, 28 capabilities), 2 roots, 13 families, 77 leaves.
  Every family was audited; decisions and merge mapping are in the fixture README. Clarifications
  distinguish inclusion from ordinary reads, actual pointer-validity defects from generic crashes,
  input amplification from resource lifecycle faults, loading/intake/installation stages, information
  content from storage format, and native/runtime/OS execution and authority scope.
- Remapped 17 benchmark cases without changing their order, source lists or factual rationales.
  Current counts: 183 selections, 49 multi-label cases, 49/92 directly covered nodes. Fingerprint:
  `3a5ec3cf8a5fada4148f981d3b405ded6c14812dffb292b740144190d40b85f6`.
- Updated the executable pair, 50-case report, node definitions/design, both READMEs and the existing
  in-chat plot. The plot uses the revised data/leaf count and maps saved retired selections to their
  merged IDs. No runtime code, prompts, tests, original fixture data or frozen contracts changed.
- Validation passed: exact node/leaf counts, unchanged parents, retired-ID removal and description
  references, exact merge/dedup projection, 50-case source/fact preservation, hierarchy normalization,
  loaders/fingerprint, report/key/design parity, Markdown whitespace and `git diff --check`.
  Offline JS checks passed 92-node rendering, merged family/leaf navigation, back navigation,
  320px geometry and retired-ID state restoration. Browser rendering was not inspected.
- Focused suite remains 33 passed/3 failed from the pre-existing hybrid expectation edits; all
  36 pass against committed hybrid expectations in a temporary copy. Those edits remain byte-for-byte
  unchanged. No live agent evaluation or new network research was required for semantic consolidation.
- No required work remains. Proposed commit for the still-uncommitted new fixture and revision:
  `feat(fixtures): add clarified security-task taxonomy and benchmark`. No commit created.

## Security-task 50-CVE annotation (completed 2026-11-12)

- User authorized independently researching/classifying the existing 50 test CVEs against the
  new taxonomy, selecting all supported labels and delivering concise explanations and sources.
- Definitions are frozen from the reviewed proposal into `fixtures/security_tasks/taxonomy.json`;
  no definition changes are being made in response to benchmark evidence. Runtime code stays unchanged.
- Completed online research in disjoint ranges and an independent consistency/chain-attribution review.
  Existing expected labels are leads only; existing fixture edits and `tmp.txt` remain untouched.
- Important review issues: standalone effects versus multi-CVE chains; generic-parent fallback;
  uncertain CVE attribution in NetScaler research; intended scripting versus injection.
- Originally delivered the matching expected JSON, `classification-notes.md` (50 explanations, sources and
  conditions), fixture README and main README usage pointer. Before the revision above there were 186 label selections,
  49 multi-label cases and 53/100 directly selected nodes. Fingerprint:
  `1e59445abcf44ed858b22a8651a14a4081244974031ec7360910891061da436c`.
- The evidence policy includes explicitly documented conditional variants and same-CVE outcomes,
  without automatically closing RCE over every possible impact. Sophos's concrete file/credential,
  persistence and native/managed execution outcomes are retained; its apparently unused namespace
  helper and downstream domain effects are excluded. Generic parents intentionally expose gaps.
- Validation passed: all 100 JSON definitions equal the reviewed proposal, all 50 CVEs preserve
  original order, labels/sources/report agree, ancestor suppression and loaders/fingerprint are valid,
  Markdown whitespace and `git diff --check` pass. No live agent or exploit execution occurred.
- Focused taxonomy/evaluation suite: 33 passed, 3 failed against the working tree. These failures
  predate this change: existing hybrid expected-label edits break projection agreement and the
  historical seven-multi-label-case assertions. All 36 tests pass using committed hybrid expectations
  in a temporary fixture copy; existing user edits and tests were not modified or weakened.
- Next: developer review of annotations/conditions; no implementation work remains for this unit.
  Proposed commit: `feat(fixtures): add security-task taxonomy and researched CVE benchmark`.
  No commit created; approval is required by AGENTS.md.

## Independent taxonomy design research (2026-11-11)

- User requests a roughly 100-node hierarchy covering causes and impacts, inspired by classic
  cybersecurity tasks and CTFs rather than derived from CWE; invited design questions.
- Inspected all three fixture variants and core taxonomy/evaluation contracts. Existing fixtures
  are 9/39/84-label views of one mechanism model, sharing 50 CVEs. Single-parent hierarchies,
  independent roots and multi-label selections already support separate cause/impact branches.
- User selected separate mechanism/impact branches with CTF connections, explanation/remediation
  utility, supported conditional capabilities, selectable parents, and manageable custom distinctions.
  Scope is ~100 total nodes and broad real-world coverage. Deliverable is a research-backed design
  proposal before executable fixture creation. Runtime code must remain unchanged; investigation
  intentionally sees NVD/CWE context and web tools but no target taxonomy.
- Completed `fixtures/security_tasks/taxonomy_proposal.md`: 100 candidate nodes with short definitions,
  family-level remediation/CTF annotations, evidence rules, difficult boundaries and invented examples.
  Sources are linked there: picoCTF, PortSwigger, WSTG, pwn.college, CryptoHack, OWASP CI/CD and IoT
  testing, and FIRST CVSS. The draft is independently authored, not a CWE crosswalk.
- Important evaluation limit: current pipeline supplies NVD CWE IDs/catalogue definitions to
  investigation/classification. A new hierarchy cannot remove those hints or public-CVE memorization.
- Verified research/context and classification prompts: classification receives supported findings,
  selected exact evidence and CWE context, without web tools. Mechanisms and impacts can both be
  labels. Existing confidence/explanation wording emphasizes mechanisms, so impact-only decisions
  deserve checking in a later pilot; no prompt changes are proposed.
- Draft budget: 2 branch roots, 8 mechanism families, 60 mechanism leaves, 5 impact families and
  25 impact leaves; three levels. CTF disciplines annotate rather than govern parent relationships.
- Validation: `uv run --offline python` structural audit verified unique IDs, parent relationships,
  100/69/31 total/branch counts, 85 leaves and successful loading of a temporary shape through the
  existing taxonomy parser. Markdown whitespace and `git diff --check` pass. No live classification
  or Python test suite was run for this documentation-only change.
- Design review was followed by the independent annotation task recorded above. The original
  proposal remains as design context; executable JSON and researched expectations now exist.
- Existing hybrid expected-classification edits and `tmp.txt` are unrelated and were left untouched.
  No code, executable taxonomy fixture, existing benchmark or README was changed by this task.
- Added an in-chat interactive sunburst from the draft's 100 nodes, with family drill-down,
  definitions and accessible full-hierarchy navigation. The visual is stored outside the repository
  in the thread visualization directory. Syntax, node counts, navigation, state restoration and
  320px geometry passed offline JavaScript checks; browser rendering was not inspected.

## Recorded NVD CWE context (2026-11-06)

- Completed the requested single logical change on `main`: retain normalized, numerically sorted,
  deduplicated NVD CWE IDs; resolve names/descriptions through MITRE's CWE REST catalogue.
- Application composition injects the resolver. Successful definitions are reused in memory;
  catalogue access reuses the existing bounded JSON HTTP retry helper and NVD timeout/retry settings.
- Deterministic application formatting separates NVD association URLs from catalogue definition URLs.
  Context is research metadata and a persisted tool-history event, never exact vulnerability evidence.
  Both exhaustive classification and hybrid routing receive the same context independently of findings.
- Existing serialized-request token estimation/admission includes all added context. Static preflight
  remains an estimate; large contexts may cause the normal request budget rejection.
- Missing assignments are explicit; unresolved/incomplete definitions and retrieval failures retain
  identifiers with status, without invented definitions. Legacy injected sources lacking NVD metadata
  keep their existing request shape. Frozen contract fixtures are unchanged.
- Validation: full offline Python suite, including architecture and integration, passed (359 tests);
  `git diff --check` passed. Added deterministic normalization, formatting, catalogue failure/reuse,
  provenance, research-token-estimation, persistence and exhaustive/hybrid propagation tests.
- No live model or live catalogue request was used for validation. Catalogue API shape was checked
  against MITRE's published OpenAPI/Quick Start. Definitions refresh with each application instance;
  there is no persistent catalogue cache or version pin. No further implementation work remains.
- User explicitly authorized creating one commit for this task.

## Review findings remediation (2026-09-16)

- Implemented public-page IP pinning for every fetch/redirect hop. The application-owned fetch
  client ignores environment proxies and does not retain idle connections; logical hostnames stay
  in HTTP Host, HTTPS verification, and document provenance.
- Benchmark files now require integer schema version 1 and a matching taxonomy fingerprint.
  NVD retries only transient HTTP statuses, timeouts, and network failures.
- Added deterministic regression tests and updated the README. The focused integration, cache,
  evaluation, and CLI suite passed: 72 tests. The final full offline suite passed: 344 tests;
  `git diff --check` passed.
- Live run requirements: first ten ordered hybrid benchmark cases, current 100,000-token per-CVE
  ceiling, isolated temporary database/cache, no-echo credential entry, and both micro/macro F1
  strictly above 0.80. If either falls short, report without tuning or rerunning. Never put key
  values in source, configuration, commands, logs, or notes. The no-echo prompt was queued but
  never became visible in the app. It was canceled before any credential entry or live call, so
  the ten-CVE run and F1 assessment remain pending.

## Classification demo alignment (2026-09-15)

- Work is on `main`. The working tree was clean before this task. No commit should be created until
  the developer explicitly approves the proposed commit.
- The three demo taxonomies share one mechanism model:
  - flat: nine shared hybrid roots, no parent relationships;
  - hierarchical: the 39 shared hybrid labels at levels one and two, nine roots, maximum depth two;
  - hybrid: the 84-label reference, ten roots, maximum depth four.
- Shared label IDs retain identical names and definitions. The hierarchical and hybrid fixtures use
  `most_specific`; the flat fixture also retains that default policy although it has no ancestry.
- All three expected-classification files use only `schema_version`, `taxonomy_sha256`, and `cases`.
  They contain the same 50 unique CVEs in the same order and preserve the same source lists.
- Flat expectations project each benchmarked hybrid label to its nearest shared root.
  Hierarchical expectations retain levels one and two and project deeper labels to the nearest
  level-two ancestor. Converging labels are deduplicated without reordering. Rationales were
  rewritten for each taxonomy's granularity.
- On 2026-09-17, rechecked every expected selection that directly uses or descends from a revised
  definition across the 50 aligned cases. Native use-after-free, authorization, authentication,
  routing, upload, path, and nonce cases still fit. No case uses `StaleHandleUse`, `ZipSlip`,
  `HostHeaderInjection`, or `NullPointerDereference`. Expected labels and rationales need no
  changes; only the three taxonomy fingerprint values were refreshed.
- The existing online evidence was rechecked and remained consistent with all 50 hybrid
  expectations. No CVE was excluded, replaced, or classified from CVEAgent output. All seven
  cross-root multi-mechanism cases remain multi-label in every projection.
- Coverage is 8/9 flat labels, 18/39 hierarchical labels, and 22/84 hybrid labels. The
  availability-and-resources root is unrepresented; other gaps are documented without forcing
  unsupported labels.
- Under the documented 12,000-token per-request input limit and 50,000-token total budget, flat and
  hierarchical each form one exhaustive chunk. Hybrid forms two exhaustive chunks, so `auto`
  selects the hybrid scanner. “Hybrid” describes its iterative routing/pruning plus exhaustive
  subtree consumption path, not a mixture of ontology types.
- Documentation-only design notes live beside each fixture. Application code does not reference
  those Markdown files. The main README describes the shared benchmark and consumption strategies.
- Current fingerprints:
  - flat: `4ac8956192bee78de970b9d9db41a81e55b39bc9370aa70d170be3ed770a426b`
  - hierarchical: `13a5a7344910919dabd9763b1f6afc318e3fab936338a1f1de39af5c2c539fa1`
  - hybrid: `e12a7822d936b89d0885d5edfe202faf7ba75da13a93ae9e8e334d5a8300808e`
- Verification: 37 focused taxonomy, evaluation, planning, and hybrid traversal tests pass. The
  full offline Python suite passes with 320 tests. All fixture JSON parses, the independent fixture
  audit passes, application source does not reference the taxonomy Markdown files, and
  `git diff --check` passes. No live model evaluation was run.

## Repository constraints

- Use `uv` and keep ordinary tests independent of live services.
- Runtime prompts, classification algorithms, model-request settings, frozen contracts, dependency
  files, and `ARCHITECTURE.md` are outside this fixture/documentation change.
- Source package boundaries and stable diagnostic logger names are documented in `AGENTS.md`.
