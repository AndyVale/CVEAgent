# Coding-agent notes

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
