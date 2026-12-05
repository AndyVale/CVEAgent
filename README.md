# CVEAgent

CVEAgent investigates CVEs and performs evidence-backed, multi-label classification against
an arbitrary taxonomy supplied by the user. CWE is supported as one possible taxonomy, but
the implementation contains no CWE-specific classification rules. NVD's recorded weakness
associations are supporting context, independent of the supplied target taxonomy.

## Retry CVEs after a provider outage

Use `--retry-api-failures` to queue a CVE when a temporary LLM or NVD request failure
escapes the normal request retries. SQLite shows `retry_pending` and the last error.
The batch processes the other inputs before retrying the pending positions in the
same run. Each retry starts that CVE's investigation again with a fresh budget.
The delay between rounds starts at 60 seconds and doubles to a maximum of 15 minutes.
Rounds continue until the queue is empty or the process is interrupted. Restarting
the CLI starts a new run. Authentication failures, permanent errors and returned
classification results (including partial or empty results) keep their usual behavior.

For ordered LLM credential failover, set `API_KEYS` to a comma-separated list in the
environment. A nonempty list takes precedence over `API_KEY`. The classifier switches
on HTTP 401/403 or Gemini's explicit invalid-key error and retains the replacement for
subsequent requests. HTTP 429 also triggers failover after the normal request retries.
Gemini keys in one project share a quota, so changing keys cannot restore an exhausted
project quota. After exhausting the list, the classifier keeps the last credential. HTTP 503 uses the provider-outage retry path above.

## Setup

Sampling settings `runtime.temperature` and `runtime.top_p` are optional. Omit a setting
from TOML to let the provider choose its default; explicitly configured numbers are sent unchanged.
The GUI also accepts blank sampling fields as provider defaults. For Claude Haiku 5.5 through
Anthropic's OpenAI-compatible API, use endpoint `https://api.anthropic.com/v1/`, model
`claude-haiku-5-5`, and omit both sampling settings. Keep the Anthropic credential in `API_KEY`
and the search credential in `TAVILY_API_KEY`.
Direct `api.anthropic.com` requests use a compatibility adapter that moves unsupported numeric,
string-length and array-size schema constraints into field descriptions. Supported `minItems`
values, required fields and enums are retained. The canonical schemas and Python response/tool
validators remain authoritative; requests to other endpoints are unchanged. The adapted schemas
participate in request token accounting. Anthropic's OpenAI compatibility layer ignores function
`strict`, so tool arguments still require application validation. See the
[compatibility documentation](https://platform.claude.com/docs/en/cli-sdks-libraries/libraries/openai-sdk)
and [schema limitations](https://platform.claude.com/docs/en/build-with-claude/structured-outputs#json-schema-limitations).
Anthropic can add latency when compiling a new output schema. A local `runtime.timeout_seconds`
of 600 allows longer requests; `limits.max_investigation_seconds = 900` provides a longer research
admission window. The latter is an application choice, not an Anthropic requirement or a hard
end-to-end deadline; in-flight requests and bounded retries may outlast it.
 The CLI uses `config.toml`; the GUI retains its
separate configuration file.



The project uses Python 3.11+ and `uv`:

```bash
uv sync --dev
cp config.example.toml config.toml
export API_KEY="your-provider-key"
```

`config.toml` and local credentials are ignored by Git. `API_KEY` is sent to the configured
OpenAI-compatible endpoint. Tavily search uses `TAVILY_API_KEY`. The investigator treats the NVD
description as its strongest starting evidence, then uses relevant NVD references and targeted
Tavily searches to corroborate, clarify, or extend the vulnerability mechanism. The application
derives information sufficiency from the evidence-backed mechanism findings it actually produces.

## Taxonomies

Every invocation requires a JSON taxonomy. Labels need only stable IDs, names, and textual
descriptions:

```json
{
  "hierarchy_policy": "most_specific",
  "labels": [
    {
      "id": "CUSTOM-ROOT",
      "name": "Generic parent concept",
      "description": "Definition supplied by the taxonomy owner."
    },
    {
      "id": "CUSTOM-CHILD",
      "name": "Specific child concept",
      "description": "A more specific definition.",
      "parent": "CUSTOM-ROOT"
    }
  ]
}
```

`hierarchy_policy` is optional and defaults to `most_specific`, which suppresses a selected
ancestor when a selected descendant exists. `include_ancestors` adds every ancestor of a
supported label. Array-only taxonomies remain supported and use the default policy.

Validation rejects empty taxonomies, blank fields, duplicate IDs, unknown parents, hierarchy
cycles, hierarchies deeper than 64 parent links, and unknown hierarchy policies. Required
strings are trimmed. An optional top-level `name`, other top-level metadata, and extra label
fields are retained in the canonical taxonomy snapshot and fingerprint.

### Choosing a classification strategy

Classification strategy is operational configuration, not part of the taxonomy:

```toml
[classification]
strategy = "auto" # auto, hybrid, or exhaustive
pruning_confidence_threshold = 0.8
```

Flat taxonomies always use linear exhaustive chunking. Their configured strategy is ignored
and the override is logged. For hierarchical taxonomies:

- `auto`, the default, uses exhaustive classification when the entire taxonomy fits in one
  request and hybrid traversal otherwise;
- `hybrid` always performs at least one root-routing request, even for a small tree;
- `exhaustive` evaluates every label linearly without pruning.

Hybrid traversal routes all active nodes breadth-first. A node may be `supported`, `uncertain`,
or `unsupported`. Supported and uncertain nodes expand; an unsupported node prunes its
descendants only when its confidence meets `pruning_confidence_threshold`. Lower-confidence
unsupported decisions are treated as uncertain. The scanner may switch the remaining active
subtrees to exhaustive evaluation when its conservative cost estimate is no greater than
continued traversal. Remaining uncertain leaves and internal nodes without a supported
descendant receive a final evidence-backed binary evaluation.

> **Hybrid classification trades recall guarantees for efficiency.** An early routing error can
> prune the correct branch, the reserved budget guarantees only one complete root-to-leaf path,
> multi-branch vulnerabilities can return `partial`, and hybrid routing can cost more than
> exhaustive evaluation for small trees. Use `exhaustive` for benchmarks and whenever parent
> nodes are not true semantic supersets of all their descendants.

## Running classifications

```bash
uv run cve-agent --taxonomy fixtures/flat/taxonomy.json CVE-2025-6965
```

Multiple CVEs are processed independently and emitted in input order. Use `--verbose` for
safe progress diagnostics on stderr while stdout remains valid JSON:

```bash
uv run cve-agent --verbose --taxonomy fixtures/flat/taxonomy.json CVE-2025-6965
```

The verbose trace reports research turns, bounded search queries, sanitized fetched URLs,
evidence IDs, finding aspects, configured and effective classification strategy, taxonomy
chunks or routing levels, routing decisions, pruning normalization, branch sizes, cost-based
switches, supported label IDs, source-origin types, CVE-association warnings, token usage,
coverage, checkpoints, and stop reasons. It does
not log model prompts or evidence passages. URL query strings and fragments are removed,
configured credentials are redacted from provider diagnostics, and noisy dependency logs are
suppressed.

Interactive verbose output is grouped into stages with aligned timestamp, status, component,
and message columns. Normal progress is cyan, completed stages are green, incomplete outcomes
are magenta, warnings are yellow, and failures are red. ANSI color is used only when stderr is
an interactive terminal; redirected output and pipes remain plain text, and `NO_COLOR` disables
color explicitly. Stdout remains JSON-only in every case.

`--llm-min-request-interval SECONDS` overrides model pacing for one invocation.
CLI and GUI inputs accept CVE identifiers in the form `CVE-YYYY-NNNN`, with 4–12 sequence
digits; surrounding whitespace and letter case are normalized. Numeric configuration rejects
fractional values for integer fields and non-finite values such as `nan` and `inf`.

Every invocation ends with a compact mapping on stderr while stdout remains the complete valid
JSON result. The JSON, classification table, and optional evaluation report use matching
plain-text section headings and separators; the JSON heading itself is written to stderr so the
stdout document remains directly parseable:

```text
Classification summary
======================
ID             | Labels                  | Precision | Recall | F1
---------------+-------------------------+-----------+--------+---
CVE-2014-0160  | OutOfBoundsRead         | -         | -      | -
CVE-2021-41773 | PathTraversal, InfoLeak | -         | -      | -
```

Precision, recall, and F1 are `-` during an ordinary classification. Pass `--validate` to
calculate them for each CVE by comparing predicted and expected label sets.

## Graphical interface

The graphical interface is a separate local application; it does not invoke, wrap, or change
the CLI. Both presentation layers call the same `ClassificationApplication` and pipeline APIs.
Start it with the same environment credentials used by the CLI:

```bash
export API_KEY="your-provider-key"
export TAVILY_API_KEY="your-tavily-key"
uv run cve-agent-gui \
  --config config.toml \
  --taxonomy fixtures/hybrid/taxonomy.json
```

Run the GUI from the project root. On first use, `--config` is only the initialization source:
the GUI copies it to the ignored `src/cve_agent/gui/config.gui.toml`. Subsequent GUI edits are
validated and written atomically only to that dedicated file; the CLI's `config.toml` is never
modified.
Comments and unsupported provider-specific keys are preserved. Existing GUI state that still
points at the initialization source is moved to the GUI-owned file automatically.

The command starts a server on `http://127.0.0.1:8765` and opens it in the default browser.
Use `--no-browser` or `--port` to change that startup behavior. The server is deliberately
hard-bound to loopback and rejects non-local Host headers, cross-origin mutations, non-JSON
mutations, and oversized requests: analysis history can contain exact vulnerability evidence,
and this focused interface is never intended for remote access.

The GUI has a scrollable persisted-CVE sidebar, a central chat and live investigation trace,
and a separately scrollable active-configuration sidebar. Enter a CVE ID directly on the home
screen to start the existing pipeline. Selecting a stored CVE opens its chat from the beginning;
live progress follows the latest event only while the reader remains near the bottom. When
classification finishes, each selected label shows its confidence and explanation; its exact
application-owned quotation is expandable and its canonical source URL is directly clickable.
New analyses also show a human-readable evidence chain such as `NVD reference → vendor page →
Supporting quote`. Selecting a discovery, source, or quotation node reveals the search or NVD
origin, redirects and CVE-association checks, or the exact surrounding context and supported
investigation findings. Full resolved URLs appear on the source node and in its detail panel;
internal document, evidence, fetch, and event identifiers are never presented as interface
labels. Analyses created before provenance tracking retain their quotation and source link and
report that the source chain is unavailable.

Global settings use project-scoped file selectors rather than arbitrary paths. The interface
shows only the fixed relative prefixes: taxonomies are selected below `fixtures/`, SQLite
databases below `.data/`, the GUI state stays below `.data/`, the web cache stays below
`.cache/`, and the configuration is fixed at `src/cve_agent/gui/config.gui.toml`. A new SQLite
filename may be created from the selector. Canonical-path checks reject parent traversal, wrong
extensions, missing parents, and symbolic-link escapes before any file is read or written.

Pressing Enter saves global settings just like the Save button, and validation errors remain
visible without resizing the open dialog. Analysis options are opened from the Active snapshot
sidebar rather than from the CVE input. Saving options first validates the complete effective
configuration and changes no file if validation fails. Numeric controls expose their supported
ranges, enumerated values use fixed choices, hierarchical strategy controls are absent for flat
taxonomies, pruning is hidden for exhaustive scans, and web-provider-specific controls are
hidden when web research is disabled.
Every analysis stores the complete canonical taxonomy JSON and non-secret effective settings,
not only their source paths. A fresh session uses the GUI package's `config.gui.toml` and the
global taxonomy.
Selecting an old analysis copies its stored snapshot into the next draft; later draft edits
never modify that analysis. Source paths are informational, so editing or deleting the original
taxonomy file cannot change history. API keys remain environment-only and are never stored in
GUI settings or sent to the browser.

The selected SQLite database holds saved analyses. Clicking a CVE row in the left-side list
opens that specific saved analysis without running the investigator or creating another entry.
Completed pending references remain bound to the database in which their result was created, so
switching databases cannot redirect an in-flight browser response, copied configuration, or
progress warning to an unrelated analysis with the same local ID.
The wider sidebar searches full CVE IDs or case-insensitive fragments: `CVE-2020-2889`, `2889`
and `2020` all find `CVE-2020-2889`. Exact ID matches appear first, followed by recent partial
matches. Search covers the database, with **Show more saved analyses** for additional results.
Each run remains a separate row with its saved time, taxonomy and labels. Additional pages use a
stable search snapshot, so analyses created or updated while paging do not repeat or skip rows in
that snapshot; refreshing the search starts a new snapshot.

**Start another analysis** always starts a fresh run and creates a new saved entry, even for
an already analyzed CVE. Previous results remain unchanged. While the same CVE, taxonomy and
settings are queued or running in the same database, repeated submissions show that active run
instead of queuing duplicates; the UI explicitly reports this. Once it finishes, submitting the
CVE again starts another analysis. Web-document caching still applies to these fresh runs.
Runs created by the CLI and GUI use the same repository and appear in the same history.
Transient polling failures show **Connection interrupted** and retry with bounded backoff while
the backend continues running. If retries are exhausted, **Reconnect** resumes polling the same
active run and never submits a new analysis. Connectivity failures are displayed separately from
an analysis whose terminal status is `failed`, and controls remain guarded while reconnecting.

GUI progress events are appended to SQLite as the analysis runs, with stable sequence numbers, so
available progress survives a process interruption. If progress storage fails, the GUI retries a
complete idempotent flush at completion and shows a redacted warning if it still cannot be saved.
An already persisted successful result remains completed and available in history; legacy or
missing progress logs continue to use the stored research summary as a fallback. Pending aliases,
failed-job details, and progress warnings have bounded in-memory retention; persisted analyses are
never evicted by that limit.
Machine-local GUI defaults live in the ignored `.data/cve-agent-gui.json` file by default.

## Evaluating classification performance

The original three fixture pairs are progressively finer demo taxonomies built around the same 50 unique,
independently researched CVEs in the same order. They are illustrative mechanism models, not
complete or standardized vulnerability ontologies. Each benchmark requires integer
`schema_version: 1`, a `taxonomy_sha256` matching the supplied taxonomy, and a `cases` array;
every case records expected label IDs, a granularity-specific rationale, and its evidence sources.
Validation rejects missing or unsupported metadata rather than scoring against an unverified
taxonomy.

The independent [security-task fixture](fixtures/security_tasks/security_tasks_readme.md) adds a
92-node hierarchy of mechanisms and attacker capabilities after merging redundant descriptions.
Its [50-case research report](fixtures/security_tasks/classification-notes.md)
records all supported labels, three concise evidence-linked explanation bullets per CVE,
conditions and online sources. Use
`fixtures/security_tasks/taxonomy.json` with its matching `expected-classification.json`; these
answers are independently researched rather than projected from the original fixtures. The set
has 180 label selections across 49 nodes after a per-label evidence review, so it does not
cover the whole taxonomy. The fixture
README records the six merge groups and the mapping to concise semantic PascalCase IDs.
Hierarchy remains defined by explicit parent references. No live agent
evaluation is implied by these expected answers.

`fixtures/flat/taxonomy.json` contains the nine independent root families. It has no parent
relationships, so the classification step always evaluates its labels exhaustively.
`fixtures/hierarchical/taxonomy.json` contains the same nine roots and their 30 immediate
specializations. It uses `most_specific`, and all 39 labels fit in one exhaustive request under the
example 12,000-token input limit. The default `auto` strategy therefore consumes both the flat and
hierarchical demos exhaustively.

`fixtures/hybrid/taxonomy.json` is the 84-label semantic reference, with ten roots and paths up to
four levels deep. Its additional root, `StaleHandleUse`, covers recycled resource handles that do
not necessarily involve invalid memory access. Every parent is a semantic superset of its
descendants, so an unsupported parent can safely prune its subtree. A linear exhaustive scan
requires two chunks under the same input limit. With `token_budget = 50000`, `auto` selects the hybrid
scanner: it combines iterative parent routing and pruning with exhaustive scanning of an active
subtree when that is cheaper or needed for reliable completion. “Hybrid” describes this
classification path, not a mixture of ontology types. The same hierarchy could technically be
consumed with a forced exhaustive strategy.

Flat expectations project each benchmarked hybrid label to its nearest shared root. Hierarchical
expectations keep benchmarked labels at levels one and two and project deeper labels to their
nearest retained level-two ancestor. Converging projections are deduplicated in original order.
All three benchmarks retain seven cross-root multi-mechanism cases after `most_specific`
normalization and keep identical source lists. Selection starts from a commit-pinned 1,703-entry
CISA Known Exploited Vulnerabilities catalog snapshot with seed `20260910`, followed by a
documented randomized multi-mechanism stratum. CVEAgent predictions were not used as expected
answers.

Design, projection, evidence, coverage, and limitation details are documented alongside each
fixture in `fixtures/flat/flat_taxonomy_readme.md`,
`fixtures/hierarchical/hierarchical_taxonomy_readme.md`, and
`fixtures/hybrid/hybrid_taxonomy_readme.md`. These Markdown files are documentation only and are
not consumed by the application. Set `token_budget = 50000` or higher before running the hybrid
benchmark; the example 12,000-token total budget cannot reserve a complete hybrid branch plus
useful investigation capacity.

Run the complete benchmark without listing CVE IDs:

```bash
uv run cve-agent \
  --taxonomy fixtures/flat/taxonomy.json \
  --validate fixtures/flat/expected-classification.json
```

Or run a cheaper subset while developing:

```bash
uv run cve-agent \
  --taxonomy fixtures/hierarchical/taxonomy.json \
  --validate fixtures/hierarchical/expected-classification.json \
  CVE-2021-27103 CVE-2021-41773
```

To exercise adaptive routing rather than the smaller hierarchy, use the hybrid pair after
raising the configured token budget:

```bash
uv run cve-agent \
  --taxonomy fixtures/hybrid/taxonomy.json \
  --validate fixtures/hybrid/expected-classification.json \
  CVE-2021-27103 CVE-2021-41773
```

With `--validate`, the classification table contains per-CVE precision, recall, and F1. The
aggregate report that follows includes exact matches, micro precision/recall/F1, macro-F1 over
labels present in the selected evaluation, per-label precision/recall/F1 and confusion counts,
the number of partial or failed cases, and every mismatch. Partial results can contribute their
validated labels to precision/recall, but never count as exact matches. The normal JSON remains
on stdout, so it can still be redirected independently from the human-readable report.

The full benchmark can require many model and search calls. Keep the configured request pacing
and use subsets for prompt iteration before spending quota on all cases.

## Classification flow

For each CVE, the system:

1. retrieves NVD first and records its English description as exact initial evidence;
2. conducts taxonomy-independent supporting research, preferring relevant NVD references and
   using targeted web search when it can add technical detail;
3. packs fetched source text into stable, coherent passages bounded around 900 characters;
4. builds a concise profile from any supported high-level findings; its topics are guidance,
   not mandatory fields;
5. selects exhaustive or hybrid taxonomy scanning from the taxonomy shape and operational
   configuration;
6. validates every direct classification or routing response, resolves any required uncertain
   nodes, merges supported candidates, and only then applies the hierarchy policy.

Investigation is identical for flat, exhaustive hierarchical, and hybrid hierarchical runs.
The taxonomy and classification strategy are never exposed to research, and `search`, `fetch`,
`record_evidence`, and `finish_investigation` are research-only tools. Classification uses
structured model requests without web tools.

After the first research turn, the agent estimates whether its remaining allowance can cover
another exploration request and a final synthesis. When a limit is close, it requests a
single synthesis of the recorded evidence. It also includes the most recently fetched page
if its passages fit. A budget-limited investigation retains its `partial` status and
`token_budget` reason, even when it produces cited findings and classification covers the
whole taxonomy. Both scanners retain the bounded fallback passages alongside these findings.

Both scanners receive the recorded NVD description alongside finding-linked evidence when
the request budget permits. For a source mentioning other CVEs, the investigator receives
guidance to identify the relevant entry or chain stage. Classification marks affected
citations and can show up to 240 characters from each adjoining passage to clarify the
subject of the quote. Only the recorded quote can support a label. If the additions exceed
the initial request allowance, the scanner uses its original evidence selection.
When selected quotes include a source found through search alone, both scanners can also
see the titles, discovery paths and NVD reference tags for the selected sources. These help
evaluate whether each claimed outcome has direct support. This optional context is omitted
first when the request approaches its token limit. Quotes remain the citable evidence.

Final model decisions reference evidence IDs rather than writing quotes or URLs. The
application materializes the canonical resolved URL and exact stored passage into the public
JSON result and preserves the evidence ID. The investigator records every distinct, substantive
passage that could support a final finding immediately after fetching it and before another tool
call or finishing. It can select several passages from one document in one call. Each retains
its own evidence ID and exact quote. An invalid ID rejects the whole batch. The investigator
reuses existing records, including the NVD description.
Independently supported attacker actions, vulnerability
mechanisms, and security-boundary failures remain separate root-cause or exploitation-mechanism
findings instead of being reduced to impacts. This includes an unauthenticated attacker acting as
a trusted service. When a source reports conditional code execution, research continues far
enough to establish the attacker-input-to-interpreter transition; a generic statement that remote
code execution is possible is not treated as the mechanism. If an attempted reference has no
useful passage and search budget remains, the investigator uses targeted search before omitting
the unresolved mechanism. Finish-time promotion remains a safety fallback for a cited fetched
passage that was not explicitly recorded. Full passage IDs and document-local forms such as `1`
or `p1` are accepted when unambiguous. Search snippets are leads, never evidence. A finish call
containing unknown, ambiguous, empty, or
obviously fragmentary evidence receives one correction opportunity. If that correction is not
usable, valid findings from the original call are retained and only unsupported findings are
discarded; the reasons remain in operational metadata and persisted provenance.

Investigation gives equal priority to the vulnerability mechanism and documented attacker capabilities. Each supported impact describes the affected resource or boundary and its conditions when available.

Research may continue after a source establishes the core mechanism when another targeted source
could reveal a distinct mechanism, an important precondition, conflicting evidence, or information
that changes classification. When the important questions are covered and another source is
expected only to restate recorded facts, the investigator finishes rather than exhausting its
remaining budget. This convergence guidance does not make NVD-only research the default.

Fetched documents are indexed by normalized requested and resolved URL for the duration of an
investigation. A repeated equivalent URL returns the existing document without calling the web
adapter or consuming fetch quota; paths and query strings remain significant. Search results that
resolve to an available document are filtered before reaching the model. A direct repeat can
redisplay the stored passages once per document when deliberately requested but cannot retrieve
new information. Further repeats return a no-new-information error, so a different source is
needed for additional evidence. Every repeated model tool call is still recorded as a session
reuse rather than being hidden.

Every investigation also builds a versioned, harness-owned provenance ledger. It records the
bounded NVD and search candidates shown to the model, every search and fetch attempt, URL
normalization and redirects, the complete bounded passages shown for each fetched document,
evidence selection methods, accepted findings, and final label-to-evidence links. This ledger
also snapshots each returned label's exact taxonomy definition and ancestor path. It is
checkpointed in SQLite. Classification uses the source association and bounded adjoining
text described above. The full ledger stays available for inspection in the saved analysis.

Normal JSON does not dump the complete audit. Provenance format version 2 additionally records
whether a fetch reused a session document and whether extraction used Trafilatura or bounded raw
content, together with input/output lengths, truncation, content type, and download size. Legacy
cache entries expose unknown extraction fields instead of being invalidated. The top-level
`provenance` catalog contains only
sources and evidence reachable from returned labels, including discovery origins, fetch
details, deterministic CVE-association signals, adjacent passage context, and the investigation
claims supported by each quotation. Failed calls and unused sources remain available only in
the persisted scratchpad. Association diagnostics warn rather than reject evidence: a vendor
patch can be relevant even when it does not repeat the CVE identifier.

The terminal is an adapter around the UI-independent `ClassificationApplication`. Application
execution returns typed classification results and an optional evaluation report; argument
parsing, colored logging, JSON serialization, summary tables, and exit-code policy stay in the
CLI. The GUI reuses application and pipeline behavior without invoking or parsing terminal
output.

NVD records can contain hundreds of references. To avoid resending an oversized record on every
turn, the model receives at most 24 unique candidates, prioritizing vendor advisories, patches,
release notes, mitigations, product pages, exploits, technical descriptions, and then
third-party advisories. The complete and omitted reference counts remain explicit in the
research context.

Classification prompts require confidence in the `[0, 1]` range. For exhaustive label output,
`low`, `medium`, and `high` are compatibility-normalized to `0.35`, `0.60`, and `0.85`, and
percentage strings are converted to decimals. Routing decisions require an actual JSON number
because confidence controls destructive branch pruning. Invalid responses receive one bounded
correction request. On a hierarchy retry, the response schema enumerates the IDs in the
current chunk. The application still checks that each required ID appears exactly once.
Taxonomy-chunk responses wrapped as a top-level JSON array remain accepted
when the active chunk is unambiguous.

Models are instructed to copy stable taxonomy IDs into every `label` field. If a provider emits
the exact human-readable name of one uniquely identifiable label from the active chunk, the
application converts it to that label's ID and logs the recovery. Ambiguous names, invented
labels, and labels outside the active chunk remain invalid and receive the bounded correction
request.

The classifier is explicitly instructed to distinguish root causes and exploitation mechanisms
from consequences: remote code execution, disclosure, denial of service, or privilege gain do
not by themselves prove a particular weakness class. Exhaustive scanning needs no final model
adjudication request. Hybrid scanning uses binary classification only for routing decisions
that remain uncertain after traversal.

Complete `classified` and `no_matching_label` results require 100% taxonomy coverage.
Strategy-neutral coverage reports effective strategy, total labels, directly evaluated labels,
pruned labels, unresolved labels, classification requests, routing levels, and completeness.
Operational metadata also records pruning diagnostics, strategy switches, token usage, stop
reason, and run ID.

## Budgets

`token_budget` is the base per-CVE prompt-plus-completion budget. Before NVD or database work
begins, CVEAgent reserves classification capacity according to the effective strategy.
Exhaustive mode reserves every taxonomy chunk. Hybrid mode reserves root routing, the most
expensive sibling-aware root-to-leaf route, and one adjudication batch. If the relevant minimum
cannot fit inside the base budget plus `finalization_overrun_percent`, the run fails preflight
without external side effects.

Classification tokens are reserved before investigation. Research cannot consume the
reserve or overrun allowance; only taxonomy scanning may enter the configured overrun.
Provider usage is used when available and conservatively estimated
otherwise. Unexpected exhaustion returns `partial` with validated labels and exact coverage.
When research stops before it can produce a profile, classification receives a bounded set of
the evidence already collected instead of silently discarding it.

`max_investigation_seconds` is a research-turn admission cutoff: after it elapses, the agent does
not begin another research interaction. A request already in progress, including its bounded
retries, may finish after that cutoff.

`max_input_tokens_per_request` controls exhaustive and routing request chunk sizes. Large or
unusually verbose taxonomies may require raising `token_budget`; preflight reports its estimated
minimum. Planning reserves room for the repeated vulnerability profile and structured-output
schema, so an input limit too small for that fixed context fails before research begins.

## Web retrieval and cache

The default `[web].retry_count = 5` allows six attempts including the initial request.
For source fetches that return HTTP 429, the five retry waits are 5, 10, 20, 40 and
60 seconds. A longer Retry-After (seconds or HTTP date) extends the wait. If it
exceeds 60 seconds, the fetch returns a rate-limit error so research can continue
with another source.
It applies to Tavily search and public-page downloads. Tavily logs the HTTP status and
retries transient network errors, HTTP 408, 425, 429, 434, 500, 502, 503 and 504.
It honors `Retry-After` on these HTTP responses. A delay over 60 seconds ends that
search and the provider retains the server cooldown for subsequent searches.
After HTTP 401 (invalid key), 432 (plan quota) or 433 (pay-as-you-go cap), that
provider instance skips further live searches. Restart the run after correcting
the credential or quota. Cached results and direct page downloads remain available.

The default search provider is Tavily. Set `[web].provider = "none"` to disable search while
retaining direct fetching of NVD references. NVD and web retries are configured independently.

Downloads are streamed, limited by `max_download_bytes`, restricted to textual content types,
and then extracted and bounded by `max_document_chars` and `max_preview_chars`. Evidence uses
the final response URL while retaining the requested URL and redirect chain. Fetching accepts
only HTTP(S) hosts that resolve exclusively to public IP addresses and connects to an approved
address for each redirect hop. The page fetcher uses direct connections, ignoring environment
proxy settings; it does not keep idle connections across requests. Search results, cached
documents, and every redirect hop are checked before use; localhost, private/link-local targets,
URL credentials, and non-web schemes are rejected. External text is always treated as untrusted
source data rather than agent instructions. Verbose logs include a safe URL and concrete reason
when a search candidate or fetch is rejected. NVD retries only transient HTTP errors, timeouts,
and network failures; permanent HTTP errors fail immediately.

NVD requests (including retries) are spaced at least 6.1 seconds apart across clients in
one process. HTTP 429 responses trigger a cooldown of at least 30 seconds; valid `Retry-After`
seconds or dates can extend retry waits for transient failures. NVD 429/503 cooldowns survive
exhausted retries so the next CVE does not immediately hit the same service. A server-requested
wait above 60 seconds fails the current CVE without retrying early; later CVEs also fail quickly
while more than 60 seconds of that cooldown remain. Retries still obey `[nvd].retry_count`.
Persistent NVD outages can therefore still fail CVEs before any LLM call. Independent processes
or other users behind the same public IP can still cause shared-service throttling.
The current NVD adapter does not send an NVD API key; `API_KEY` authenticates the LLM only.
CWE catalogue failure logs identify that service separately from NVD.

Fetch failures expose a category, HTTP status when available, failed logical URL, exclusion
scope and guidance. Recognizable bot challenges and empty JavaScript application shells are
rejected before extraction or caching, and existing cache entries are checked again before use.
Rejected cached responses are removed without an immediate retry, allowing a later investigation
to retrieve the URL afresh.
Detection is conservative: mentioning CAPTCHA or bot challenges in a substantive article does
not itself reject the article. PDF retrieval remains unsupported.

After bounded retries, 5xx responses, timeouts, connection failures and HTTP 429 exclude the
failed origin (scheme, hostname and effective port) for the rest of the current CVE investigation.
Other 4xx failures exclude only the requested URL; corrected URLs and other pages remain eligible.
Redirect failures retain the logical destination URL and exclude the original requested alias too.
Subsequent searches omit excluded sources, and attempted fetches of known excluded sources perform
no network request and consume no additional fetch quota. The model receives `source_exclusions`
in its research context, with the same structured failures preserved in investigation history.
Exclusions reset for each CVE and do not permanently blacklist an origin.

Searches and fetched documents are cached under `[web].cache_dir`. The cache has no automatic
expiry. Writes replace entries atomically. Malformed JSON or invalid cache structures are
refetched and replaced after successful retrieval; filesystem access errors and unsafe URLs
still raise errors. To reset it, delete only the configured cache directory; with the example configuration:

```bash
rm -r .cache/cve-agent/web
```

## Persistence and exit codes

SQLite schema version 3 uses one repository for the CLI and GUI:

- `runs` stores immutable canonical taxonomy and non-secret settings snapshots with fingerprints;
- `analyses` stores lightweight per-CVE lifecycle, labels, errors, and timestamps;
- `analysis_payloads` contains the current checkpoint or final result;
- `analysis_events` contains incrementally appended, sequenced progress events;
- `provenance_records` keeps internal and public evidence audit data separately.

History queries do not load result, checkpoint, taxonomy, settings, or provenance JSON. Exact
cache lookup uses the stored CVE and snapshot fingerprints. Completion atomically replaces the
checkpoint payload with the result and keeps one authoritative token/coverage ledger. Stale
running analyses are recovered as interrupted.

Schema versions 1 and 2 are intentionally not migrated. Move or remove an incompatible database
explicitly; the application never deletes or rewrites it automatically.

Exit codes are:

- `0`: every CVE is classified, has no matching label, or lacks sufficient information;
- `2`: at least one CVE is partial or failed;
- `3`: invalid CVE, taxonomy, or evaluation input;
- `4`: fatal configuration, preflight, provider-initialization, or persistence error.

## Development

Tests are deterministic and require no live web or model service:

```bash
uv run pytest -q
```

Source code is grouped by responsibility under `src/cve_agent/`:

| Package | Responsibility |
| --- | --- |
| `investigation` | Research agent, tools, evidence, profiles and research provenance |
| `classification` | Planning, exhaustive/hybrid scans, validation, finalization and evaluation |
| `persistence` | SQLite schema, transactions, history queries and payload codecs |
| `cache` | Web-cache files and persisted-result reuse policy |
| `cli` / `gui` | Independent terminal and graphical interfaces |
| `application` | Shared application service, pipeline, coordination and adapter construction |
| `core` | Shared records, taxonomy, configuration and interface contracts |
| `runtime` | Token accounting, model requests, pacing and diagnostics |
| `integrations` | NVD, Tavily, HTTP retrieval, extraction and URL validation |

Tests follow the same grouping. Run a focused suite with, for example,
`uv run pytest -q tests/gui` or `uv run pytest -q tests/classification`.
`tests/integration` covers complete flows and frozen model-request/result contracts;
`tests/architecture` checks import cycles and package boundaries. Ordinary tests use fixtures
and mocks, never live providers.

Python callers use `cve_agent.application.factory.create_application` and
`cve_agent.application.service.ClassificationApplication`. Internal import paths were reorganized
without legacy forwarding modules; the CLI and GUI commands and persisted formats are unchanged.

The default Tavily client reuses HTTP connections, while public-page downloads use a reusable
client without idle connection reuse. Both are closed when the run ends, including on failure.
Injected clients and web sources remain owned by their caller. When using `create_web_source`,
`WebClient`, or `TavilySearchProvider` directly, call `close()` in a `finally` block after use.

History search uses the shared `HistorySearch` criteria record, translated into parameterized
SQLite filters before cursor pagination. Cursors bind the normalized criteria, initial row/run
snapshot and immutable ordering key. Additional taxonomy, label or metadata filters can extend
that record and cursor payload without coupling search to browser-side result rendering. The
sidebar also filters visible rows immediately against the current input, so non-matching CVEs
remain hidden while updated results are being fetched.

GUI browser code is split into CSP-compatible request, polling, history, configuration, evidence
rendering and orchestration assets, loaded directly without a framework or build step. Executable
behavior checks use Node’s built-in test runner without npm dependencies:
`node --test tests/gui/*.test.cjs`.

### Recorded NVD CWE context

NVD weakness identifiers are normalized to `CWE-<positive integer>`, deduplicated, and
ordered numerically. Placeholder assignments (`NVD-CWE-noinfo`, `NVD-CWE-Other`) and
malformed identifiers are excluded. Names and descriptions come from the authoritative
[MITRE CWE REST catalogue](https://github.com/CWE-CAPEC/REST-API-wg/blob/main/Quick%20Start.md),
never from the model or the custom target taxonomy. Successful lookups are reused in memory
for the application lifetime; requests reuse the configured NVD timeout and bounded retry policy.

Application code formats a deterministic context block for investigation and every downstream
classification/routing request. Its complete serialized content participates in the existing
request token estimation and admission limits; oversized requests can exhaust the budget.
NVD association provenance and catalogue definition URLs are separate fields. The context
is persisted in investigation tool history, separately from exact vulnerability evidence.
A definition alone never establishes that the CVE exhibits that weakness. Research remains
independent of the target taxonomy; classification still needs vulnerability-specific evidence.

No valid assignments produces an explicit absence message without catalogue requests. Unknown
IDs or incomplete definitions retain the ID with `unresolved` status. Network, malformed-response,
or service failures retain the ID with `retrieval_failed` status and do not stop investigation.
Missing names and descriptions are never invented. Failed lookups are not cached.
