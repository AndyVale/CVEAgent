# Why security-task classifications disagree

**December 1, 2026.** On the 50-case run, the largest deficit is recognizing supported attacker capabilities. The agent recovered 44 of 110 expected capabilities and 40 of 70 mechanisms. The most useful first experiment is to hold the model and taxonomy fixed and vary which target-specific evidence the classifier receives. Two independently supported changes to the references move micro-F1 from 0.5581 to 0.5611 with identical predictions. Neither reference repair nor routing repair alone explains the shortfall.

## Which results count

The [taxonomy](taxonomy.json) has 92 nodes, two roots and the `most_specific` policy. Its canonical fingerprint is `91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0`. The [reference file](expected-classification.json) has 180 direct selections across 50 CVEs. Its file SHA-256 is `d5661f9f8d5ab8088645448caa765d45ace5155e82101a5da33703fd653a7530`. This second identifier matters because annotations can change while definitions stay fixed. Code references below refer to the checkout at `6979bdf`. The saved runs do not establish which exact source revision issued each request.

The three SQLite run snapshots match the fixture definitions, hierarchy and IDs. The five other runs in the old database have different fingerprints, including one with 92 nodes. Every scored label set in the analysis summary matches its saved result payload. All three compatible runs used `gemini-3.1-flash-lite`. The smaller runs repeat CVEs from the full run. Each row below is scored separately.

| Database under `.data` and run | Cases | Classified / partial / failed | TP / FP / FN | Precision | Recall | Micro-F1 | Exact |
|---|---:|---:|---:|---:|---:|---:|---:|
| `cve-agent.sqlite3`, run 1 | 50 | 45 / 3 / 2 | 84 / 37 / 96 | 0.6942 | 0.4667 | 0.5581 | 8 |
| `cve-agent_old.sqlite3`, run 6 | 1 | 1 / 0 / 0 | 4 / 0 / 1 | 1.0000 | 0.8000 | 0.8889 | 0 |
| `phase1-validation-20261115/run.sqlite3`, run 1 | 6 | 4 / 1 / 1 | 8 / 2 / 18 | 0.8000 | 0.3077 | 0.4444 | 2 |

TP, FP and FN here measure agreement with the pinned reference. Each extra or missed direct label costs one error. A parent/child substitution costs one of each. The [evaluator](../../src/cve_agent/classification/evaluation.py) includes partial predictions in micro counts and excludes partial and failed results from exact matches. On the 45 classified cases alone the counts are 84 / 36 / 80, with micro-F1 of 0.5915. The 96 misses therefore include 16 from partial or failed cases. The end-to-end denominator remains 50.

## What changes when the reference is reviewed

Use a source passage that identifies the CVE, the affected component and the fact required by the definition. An NVD description or CNA statement can supply that fact. A CWE describes a weakness class and can direct the review. A product-wide impact list, a CVSS vector, or a typical service privilege does not establish a specific consequence. A conditional outcome qualifies when the source identifies its prerequisite. Apply the same standard to predictions, expectations and cases where both agree. The reference overlay below is a proposal for review.

| CVE | Proposed change | Decisive evidence and implication |
|---|---|---|
| CVE-2020-15999, FreeType | Add `NativeProcessExecution`. Retain the four existing labels. | Project Zero attributed the in-the-wild **Chrome renderer** execution stage to this CVE. The narrower crash observation in the fixture describes another aspect of the same defect. The agent selected the right execution label, but cited an NVD passage that only describes potential heap corruption. Give label credit and flag the weak citation separately. [Project Zero's campaign analysis](https://projectzero.google/2021/02/deja-vu-lnerability.html) |
| CVE-2016-9079, Firefox/Tor | Add `SystemDataDisclosure`. Retain the two existing labels. | Mozilla associated the Windows incident with the SVG vulnerability and observed transmission of the system's IP and MAC addresses. These are host network identifiers hidden from the remote party in this setting. Both annotation and prediction omitted this observed consequence. Its absence from the saved findings explains why an agreement-only review would miss it. [Mozilla advisory](https://www.mozilla.org/en-US/security/advisories/mfsa2016-92/) and [incident account](https://blog.mozilla.org/security/2016/11/30/fixing-an-svg-animation-vulnerability/) |

| Main run, predictions fixed | TP / FP / FN | Precision | Recall | Micro-F1 | Exact |
|---|---:|---:|---:|---:|---:|
| Published fixture | 84 / 37 / 96 | 0.6942 | 0.4667 | 0.5581 | 8 / 50 |
| Two proposed additions, 182 reference selections | 85 / 36 / 97 | 0.7025 | 0.4670 | 0.5611 | 7 / 50 |

Neither addition affects the two smaller runs. The lower exact-match count is useful evidence of a shared omission. These figures measure the effect of this review on this dataset. New predictions are needed to measure any change in the agent.

**Six cases deserve a second annotation decision.** Four concern the required evidence for `NativeProcessExecution`. The two WebKit cases CVE-2023-23529 and CVE-2021-30661 have native defects and arbitrary execution but the cited Apple rows do not describe the execution mode. Pulse CVE-2021-22894 and Cisco ASA CVE-2016-6366 have native defects and arbitrary execution yet their reference uses the parent. Cisco also describes an observed implementation. Pin a passage establishing attacker-controlled native instructions or control flow in the affected user-mode process before choosing the child. Privilege alone cannot resolve this.

Two Solr cases concern the boundary between intended scripting and untrusted configuration or template admission. Their child descriptions allow both readings unless the review also applies the ancestor's literal-data criterion. Keep the existing IDs for these six cases in the proposed overlay pending adjudication. Excluding all six cases gives 76 / 27 / 89 and F1 0.5672 on 44. If only the two Apple execution labels move to the parent, the overlay gives F1 0.5743 on 50. [Apple, 2023](https://support.apple.com/en-asia/102800), [Apple, 2021](https://support.apple.com/en-by/103126), [Pulse NVD record](https://nvd.nist.gov/vuln/detail/CVE-2021-22894), [Cisco PSIRT](https://blogs.cisco.com/security/shadow-brokers), [Apache Solr advisories](https://solr.apache.org/security-news2.html)

## Where information goes missing

The [specification](../../PROJECT_SPECIFICATION.md) keeps research independent of the taxonomy. The pipeline retrieves the CVE, adds CWE context, presents references and fetched passages to the investigator, then passes supported findings and selected evidence to the classifier. The router and direct classifier share this input. The public provenance describes final labels. The internal ledger also retains fetched passages and rejected or unused evidence. The main database contains no rows in `analysis_events`, and the prompts are unavailable. A finding or a coverage count is observable. Historical prompt contents and reasons for a model omission can only be inferred. Structural validation checks that evidence IDs exist. It does not test whether their passages entail the explanation. That distinction matters even for a label that agrees with the reference.

| Stage | Observation from the archive | Consequence for diagnosis |
|---|---|---|
| Retrieval | Oracle CVE-2020-14864 timed out and SonicWall CVE-2021-20016 returned HTTP 503 with empty investigations. Roundcube completed but retained NVD plus a Debian report. The independent account identifies cross-request state and mailbox effects absent from the findings. | Record the first failed operation. Distinguish an unavailable source, a shallow source, and a classifier that missed a fact. [Roundcube research](https://pentest-tools.com/blog/roundcube-exfiltrating-emails-with-cve-2021-44026) |
| Attribution | Apple passage `86bc52797d7ae724:p13` contains the target ID at the end of one entry. The termination claim in the next WebRTC entry belongs to CVE-2020-7463. The final target label cites that very passage. V8's final sandbox-escape explanation explicitly invokes a second CVE. | Verifying that a quote exists or contains the target ID is insufficient. Verify the subject of each claim across section boundaries. Attribution can also be explicitly corrected in the body, as in the SonicWall research. [Apple bulletin](https://support.apple.com/en-by/103126) and [CrowdStrike correction](https://www.crowdstrike.com/en-us/blog/how-ecrime-groups-leverage-sonicwall-vulnerability-cve-2019-7481/) |
| Passage selection | Zerologon's fetched passages `06bdbe72dd559717:p3` and `:p4` address the fixed IV, peer identity and password change. The retained web evidence is `:p1`. The MikroTik report contains shell/control-state detail later in the document while the investigator retained `0600e3155be8bc74:p2`. | A better search provider would still return pages the application already had. Measure recovery of facts from the same retrieved documents. [Passage construction](../../src/cve_agent/investigation/evidence.py) and [recording tools](../../src/cve_agent/investigation/tools.py) |
| Findings and handoff | With referenced evidence present, `profile_evidence` forwards only finding-linked records. Nine main-run cases have one recorded but unlinked passage each. Several are unhelpful, including the Qualcomm HTML shell. OFBiz retained only an affected-version finding after three findings lost their citations. Its internal finish event names `correction_budget_exceeded`. The public partial result omits the stop reason. | Preserve source quality, distinguish fetched/recorded/forwarded, and test a bounded selection before increasing context size. The main run retained at most five findings per case against a code limit of ten. [Profile builder](../../src/cve_agent/investigation/profile.py), [handoff](../../src/cve_agent/classification/context.py), [finish handling](../../src/cve_agent/investigation/runner.py) |
| Classification | For Log4j, the NVD evidence and finding describe code loaded from an external endpoint, yet the component-selection label is absent. Metro's default external binding and MLflow's address re-resolution appear in finding-linked evidence. The more specific credential condition on MLflow also appears in fetched passage `5a7d8bc5c15eec84:p8`, outside the two retained records. | A single CVE can exhibit both a classification omission and a selection failure. The prompt already asks for every independently supported label. Retrieving the same evidence again cannot resolve every omission. [Classifier instructions](../../src/cve_agent/classification/prompts.py) and [MLflow advisory](https://github.com/mlflow/mlflow/security/advisories/GHSA-7gwp-5pfp-969j) |
| Routing and finalization | Forty-six main-run analyses report 92 evaluated, zero pruned and one switch from hybrid to exhaustive scanning. Two report zero evaluated after the root response returned `IdentityAuthorityFailure`, a valid taxonomy ID outside the two-root chunk. The other two failed before scanning. | Incorrect pruning cannot explain the 85 missing labels in the 46 fully scanned cases. The two invalid routes account for seven missing labels. The schema accepts any nonempty label string, validation rejects out-of-chunk IDs and the retry is bounded. Hierarchy normalization subsequently removes selected ancestors of selected descendants. [Routing schema](../../src/cve_agent/classification/schemas.py), [hybrid scanner](../../src/cve_agent/classification/hybrid.py), [finalization](../../src/cve_agent/classification/finalization.py) |

## Which interventions to test first

1. **Establish a repeatable comparison and adjudicate the reference.** Retain both reference versions and the two independent source links. Have a second reviewer classify the six open cases from the definitions and sources before showing the predictions. Freeze evidence, taxonomy, model settings and token ceilings for paired comparisons. Report end-to-end TP/FP/FN, precision, recall, micro-F1, exact matches and completion separately. Record the model revision when available. Reserve CVEs from prompt development, and ultimately check generalization on independently annotated new cases.
2. **Make attribution and evidence selection observable.** Carry section headings, the subject CVE, source passage IDs and conditions alongside candidate findings. Permit a heading or neighboring passage to establish the subject on a single-CVE page. On a multi-CVE bulletin, bind the claim to its own entry; mark a different stage or an ambiguous association explicitly. At finish, check for distinct, useful facts already in the fetched passages, including concrete effects. Compare current finding-only selection with a bounded supplement of target-specific passages from the same corpus. Require Apple/V8 cross-CVE claims to disappear, QNAP's correct XSS classification to survive, and MikroTik/Zerologon evidence coverage to improve. Inspect token cost and new unsupported labels.
3. **Test classification completeness with the evidence held fixed.** In an exhaustive replay compare the current prompt with a review of each independent, source-backed claim against the supplied definitions. Ask which other supplied label that same fact supports, and which defining property justifies a child. Preserve conditional outcomes and citations. Keep the prompt taxonomy-neutral. Log4j and Metro test omissions with available evidence. NetScaler and the eight extra `AdministrativeAuthority` selections test overstatement. Report separate mechanism and capability scores, using the same evidence in both arms. The original mechanism and capability F1 scores are 0.6838 and 0.4783, respectively.
4. **Recover from invalid routes within the existing budget.** Test an allowed-ID enum for the current routing chunk, retaining server-side validation of coverage, duplicates and evidence. If the bounded correction still fails, try exhaustive evaluation of the unresolved set when budget allows. Exercise the exact bad root ID with a deterministic model double and keep successful siblings on a later-level failure. Verify that exhausted budgets yield a typed partial result. Even giving both root failures perfect answers would leave substantial omissions elsewhere.
5. **Treat taxonomy simplification as a measurement.** Project both sides to their nearest family (or retain a selected root), deduplicate within each CVE and score the same original run. TP/FP/FN become 100 / 19 / 55 and F1 0.7299. This changes the question by hiding distinctions, including execution context and authority. Five original extra labels are strict ancestors of a missing expected label and ten are descendants of one. A blanket preference for children could increase errors. Clarify the Solr boundary and the native-execution evidence threshold, then repeat the fine-grained evaluation before proposing a merge.

## Reproducing the comparison

Open each database with SQLite read-only mode. Select runs by the full fingerprint above and compare the parsed taxonomy snapshot to the fixture. The following query returns one row per persisted input. Use the same database, run and input position for every evidence lookup because document-local passage numbers repeat across sources.

```sql
SELECT a.run_id, a.input_position, a.cve_id, a.status, a.label_ids_json
FROM analyses AS a
JOIN runs AS r ON r.id = a.run_id
WHERE r.taxonomy_sha256 = '91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0'
ORDER BY a.run_id, a.input_position;
```

For each run, load the pinned JSON through `load_benchmark`, select exactly its CVEs, and pass their saved statuses and label sets to `evaluate_results`. For the reviewed score, append only the two labels listed above to their respective cases in memory. Join `analysis_payloads` (kind `result`) to inspect findings, recorded evidence, tool history and classification coverage. In `provenance_records`, the `internal` payload contains the retrieved passages. The main and phase-1 runs began on November 15 at 14:44 and 18:17 UTC, respectively. Their settings fingerprints differ. A future paired replay should bypass saved-result reuse so the experimental classifier actually runs.

## Repeated cases

The six-case phase-1 subset scored 0.4444 versus 0.5238 for the same six CVEs in the main run. The old one-case PAN-OS result has the identical four predictions and missing path label as the main run. The difference on six cases mixes changes in evidence, model output and operational failures. It does not estimate a general regression or the effect of any single intervention.

| Repeated CVE | Alternate result relative to the main run |
|---|---|
| CVE-2024-3400 | Classified. Same predicted IDs. |
| CVE-2020-1027 | Classified. Removed `NativeBoundsViolation`. |
| CVE-2025-27038 | Failed. Removed `ExecutionSandboxEscape`, `NativeLifetimeViolation`, `PrivilegedMachineExecution`. The provider returned HTTP 429 (quota). |
| CVE-2021-30632 | Classified. Added `NativeBoundsViolation`, `ProcessTermination`. Removed `ExecutionSandboxEscape`. |
| CVE-2021-30661 | Classified. Added `NativeProcessExecution`. Removed `CodeExecution`, `ProcessTermination`. |
| CVE-2020-1472 | Partial. Removed `AdministrativeAuthority`, `IdentityProofBypass`. The same out-of-chunk root ID recurred. |
| CVE-2024-27443 | Classified. Same predicted IDs. |

In the phase-1 V8 result, the restored bounds label is supported by NVD. The new termination label cites the same NVD passage but its explanation only says that corruption typically causes crashes. For the WebKit repeat, removing the neighboring CVE’s termination claim improves attribution even though the native execution subtype remains open.

## Case-by-case judgments

Each case link opens the original annotation with its sources. The three label columns reconstruct both original sets. The entries below compare the saved record with the defining property, the original source rationale and, where decisive, the additional primary sources above. Only the two explicitly proposed additions change the scoring reference. A retained label is a review judgment on the available sources. The archive cannot show the words of an unsaved historical request.

### 01. CVE-2021-27103

| Shared | Prediction only | Reference only |
|---|---|---|
| `OutboundRequestRedirection` | — | — |

The saved NVD description assigns server-side request redirection to this CVE. The multi-CVE incident adds no attributable downstream outcome here. Agreement is defensible. [Reference evidence](classification-notes.md#01-cve-2021-27103)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 02. CVE-2024-27443

| Shared | Prediction only | Reference only |
|---|---|---|
| `BrowserContentInjection`, `BrowserOriginExecution` | — | — |

The saved NVD record identifies both malicious calendar content and execution in the victim's webmail session. Both labels have direct support. [Reference evidence](classification-notes.md#02-cve-2024-27443)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `32901a8b9f6cdf6f:p5`, `nvd-description`.

### 03. CVE-2018-7445

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeBoundsViolation`, `NativeProcessExecution` | `AdministrativeAuthority` | `OSCommandExecution`, `ProtectedStateChange` |

The archive includes the discoverer's account of overwritten control state and command execution, beyond the retained overview. The extra authority decision cites typical process privileges. The reviewed source does not identify that privilege level. [Reference evidence](classification-notes.md#03-cve-2018-7445)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `0600e3155be8bc74:p2`, `nvd-description`.

### 04. CVE-2020-14864

| Shared | Prediction only | Reference only |
|---|---|---|
| — | — | `ResourcePathEscape`, `SystemDataDisclosure` |

Retrieval timed out before evidence collection. The fixture's original report describes an out-of-scope filesystem location and disclosure of a system file. The empty prediction gives no information about classifier discrimination. [Reference evidence](classification-notes.md#04-cve-2020-14864)

Run record — failed, no scan recorded. No recorded evidence.

### 05. CVE-2021-30632

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeProcessExecution`, `NativeTypeConfusion` | `ExecutionSandboxEscape` | `NativeBoundsViolation`, `ProtectedStateChange`, `SystemDataDisclosure` |

The saved NVD record itself says out-of-bounds write. The extended source analysis supports memory access, while the selected chain summary attributes the escape to a separate CVE. Both the omission of bounds and the added escape are actionable. [Reference evidence](classification-notes.md#05-cve-2021-30632)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `52572517dc000774:p2`, `nvd-description`.

### 06. CVE-2021-44026

| Shared | Prediction only | Reference only |
|---|---|---|
| `QueryStructureInjection` | `InformationDisclosure`, `StoredStateModification` | `CredentialRecovery`, `CrossRequestStateMixing`, `PrivateDataDisclosure`, `UserAccountImpersonation` |

The selected account and findings stop at SQL injection and generic database impacts. Independent authenticated-session research supports the four omitted effects/mechanisms. The cited NVD text supplies no data-modification example. The expected specific disclosure takes precedence over its generic parent. [Reference evidence](classification-notes.md#06-cve-2021-44026)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `fc151e036ee96b1c:p4`, `nvd-description`.

### 07. CVE-2016-9079

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeLifetimeViolation`, `NativeProcessExecution` | — | — |

An original exact match missed the observed disclosure of host network identifiers in Mozilla's incident account. Add SystemDataDisclosure to the proposed reference. This is a shared omission. [Reference evidence](classification-notes.md#07-cve-2016-9079)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `b31127018640d240:p1`, `nvd-description`.

### 08. CVE-2020-7961

| Shared | Prediction only | Reference only |
|---|---|---|
| `LanguageRuntimeExecution`, `UnsafeObjectRestoration` | — | `OSCommandExecution`, `OutboundRequestRedirection`, `UntrustedComponentSelection` |

The retained NVD record and overview establish unsafe restoration and runtime execution. The reference's implementation-specific source separately documents external communication, selection of an external component and an OS invocation. Scope these to the documented variant. [Reference evidence](classification-notes.md#08-cve-2020-7961)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `68877b31e4f53bfc:p1`, `nvd-description`.

### 09. CVE-2021-25297

| Shared | Prediction only | Reference only |
|---|---|---|
| `OSCommandExecution`, `ShellSyntaxInjection` | — | — |

The saved NVD record establishes command execution with authentication required. The CVE-specific research distinguishes shell interpretation here from the less specific Mitel and BeyondTrust advisories. Retain the match. [Reference evidence](classification-notes.md#09-cve-2021-25297)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `74425c5a39ee0d7a:p1`, `nvd-description`.

### 10. CVE-2021-27104

| Shared | Prediction only | Reference only |
|---|---|---|
| `OSCommandExecution` | `AdministrativeAuthority`, `ShellSyntaxInjection` | — |

The target row establishes OS commands. The saved NVD citation supplies neither shell syntax nor newly acquired administrative authority. The model's summary goes beyond its evidence. [Reference evidence](classification-notes.md#10-cve-2021-27104)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 11. CVE-2021-20028

| Shared | Prediction only | Reference only |
|---|---|---|
| `CredentialRecovery`, `QueryStructureInjection` | `AdministrativeAuthority`, `StoredStateModification` | — |

SQL injection is explicit. CrowdStrike's attribution correction and observed session-credential disclosure support the reference. The agent got the disclosure label while citing weaker material; neither stored writes nor administrative control follow from the cited NVD description. [Reference evidence](classification-notes.md#11-cve-2021-20028)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 12. CVE-2021-44228

| Shared | Prediction only | Reference only |
|---|---|---|
| `LanguageRuntimeExecution`, `OutboundRequestRedirection`, `ServerCodeInterpretation` | — | `UntrustedComponentSelection` |

The selected NVD record describes externally loaded code, meeting the component-selection definition. The findings already include the relevant fact and the scan was complete. This is a classifier-side omission candidate. [Reference evidence](classification-notes.md#12-cve-2021-44228)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `3a6e0ee8add06bc7:p14`, `nvd-description`.

### 13. CVE-2020-1027

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `NativeBoundsViolation` | `PrivilegedMachineExecution` | `ExecutionSandboxEscape`, `NativeProcessExecution`, `ProtectedStateChange`, `SystemDataDisclosure` |

The retained profile conflates the kernel wording in NVD with execution mode. Project Zero identifies the affected user-mode process, memory access and boundary crossing. Preserve SYSTEM authority separately from kernel execution. [Reference evidence](classification-notes.md#13-cve-2020-1027)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `3992b2498e5005ce:p1`, `nvd-description`.

### 14. CVE-2023-23529

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeTypeConfusion` | `CodeExecution`, `InformationDisclosure`, `ServiceDisruption` | `NativeProcessExecution` |

Apple's target row supports type confusion and code execution. The bulletin-wide impact list used for disclosure and disruption does not attribute either to this target. The execution subtype remains open. [Reference evidence](classification-notes.md#14-cve-2023-23529)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `94f0c3cecbddc746:p1`, `nvd-description`.

### 15. CVE-2025-11953

| Shared | Prediction only | Reference only |
|---|---|---|
| `OSCommandExecution`, `ShellSyntaxInjection` | — | `MaintenanceSurfaceExposure`, `StoredStateModification` |

The binding of the development server to external interfaces is in the saved NVD passage and findings. File creation is a separate observed Windows outcome in the fuller source. Only the first omission can confidently be assigned to classification on the selected context. [Reference evidence](classification-notes.md#15-cve-2025-11953)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `39e46baee8f25302:p1`, `nvd-description`.

### 16. CVE-2017-8291

| Shared | Prediction only | Reference only |
|---|---|---|
| `ExecutionSandboxEscape`, `NativeTypeConfusion`, `OSCommandExecution` | — | — |

The saved NVD description establishes the specific type error, command execution and failure of a documented sandbox. The agreed three labels capture distinct facts. [Reference evidence](classification-notes.md#16-cve-2017-8291)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 17. CVE-2022-40765

| Shared | Prediction only | Reference only |
|---|---|---|
| `OSCommandExecution` | `ShellSyntaxInjection` | `InterpretationFailure` |

Mitel identifies command injection and command execution. Neither the vendor language nor the selected NVD evidence identifies shell grammar. Retain the mechanism parent. [Reference evidence](classification-notes.md#17-cve-2022-40765)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `72fca9720fb6f157:p1`, `nvd-description`.

### 18. CVE-2014-100005

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `BrowserIntentBypass`, `StoredStateModification` | `OSCommandExecution` | — |

D-Link documents administrator-context configuration changes. The saved rationale for the extra execution label cites a fixed diagnostic action, with no evidence of an attacker-selected OS command or program. [Reference evidence](classification-notes.md#18-cve-2014-100005)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `1f1d7512d3d131da:p1`, `nvd-description`.

### 19. CVE-2022-22954

| Shared | Prediction only | Reference only |
|---|---|---|
| `LanguageRuntimeExecution`, `ServerCodeInterpretation` | — | `OSCommandExecution`, `SystemDataDisclosure` |

The retained profile captures service-side template evaluation. Rapid7 separately documents OS invocation and the returned system data under a service identity. Do not assign a separate elevation to this CVE. [Reference evidence](classification-notes.md#19-cve-2022-22954)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `abf151b20fd398f6:p2`.

### 20. CVE-2020-1472

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `IdentityProofBypass` | — | `CredentialRecovery`, `CryptoSecretRecovery`, `NetworkCommunicationLoss`, `RandomnessNonceMisuse`, `ServicePeerImpersonation`, `StoredStateModification` |

The retained web passage is introductory. Later fetched passages identify the cryptographic invariant, the impersonated peer and the password change. Additional reference evidence covers secrets and disruption of domain authentication. These are independently supported outcomes at different stages. [Reference evidence](classification-notes.md#20-cve-2020-1472)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `06bdbe72dd559717:p1`, `nvd-description`.

### 21. CVE-2019-0193

| Shared | Prediction only | Reference only |
|---|---|---|
| `LanguageRuntimeExecution` | `ServerCodeInterpretation` | `OSCommandExecution`, `UntrustedPolicyAdmission` |

The selected NVD record identifies request-supplied import policy and optional script execution. Policy admission is missing despite available evidence. The extra interpretation label depends on whether the reviewed definition includes an intentionally executable configuration field. Keep that boundary open. [Reference evidence](classification-notes.md#21-cve-2019-0193)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `72ff2d331634434f:p1`, `nvd-description`.

### 22. CVE-2024-12686

| Shared | Prediction only | Reference only |
|---|---|---|
| `OSCommandExecution` | `ShellSyntaxInjection` | `InterpretationFailure` |

BeyondTrust distinguishes existing administrator access from execution as a site user. The cited evidence supports command execution with an interpretation mechanism of unspecified grammar. File upload alone establishes neither shell syntax nor execution of the file itself. [Reference evidence](classification-notes.md#22-cve-2024-12686)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 23. CVE-2021-30661

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeLifetimeViolation` | `CodeExecution`, `ProcessTermination` | `NativeProcessExecution` |

Apple's WebKit entry supports lifetime failure and arbitrary execution. The saved citation for termination actually discusses the adjacent WebRTC issue. Keep only the execution subtype open. [Reference evidence](classification-notes.md#23-cve-2021-30661)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `86bc52797d7ae724:p13`, `nvd-description`.

### 24. CVE-2021-20016

| Shared | Prediction only | Reference only |
|---|---|---|
| — | — | `CredentialRecovery`, `QueryStructureInjection` |

HTTP 503 preceded evidence collection. The CNA description supports SQL queries and exposure of session information or passwords. This is a retrieval failure. [Reference evidence](classification-notes.md#24-cve-2021-20016)

Run record — failed, no scan recorded. No recorded evidence.

### 25. CVE-2024-32113

| Shared | Prediction only | Reference only |
|---|---|---|
| — | `ResourcePathEscape` | `AdministrativeAuthority`, `LanguageRuntimeExecution`, `OSCommandExecution`, `OperationPermissionBypass`, `RequestInterpretationFailure` |

The scan covered every label, but only the version finding survived investigation citation repair. The target's authorization/routing mismatch and conditional execution are documented in the reference sources. NVD's broad terminology cannot establish the stored filesystem escape predicted here. [Reference evidence](classification-notes.md#25-cve-2024-32113)

Run record — partial, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 26. CVE-2017-9822

| Shared | Prediction only | Reference only |
|---|---|---|
| `LanguageRuntimeExecution`, `UnsafeObjectRestoration` | — | `OSCommandExecution`, `StoredStateModification` |

The selected NVD description is sparse. The reference's primary research identifies managed object behavior and a stored file; primary incident guidance separately supports OS commands. Attribute these to matching affected versions. [Reference evidence](classification-notes.md#26-cve-2017-9822)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 27. CVE-2021-22894

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `NativeBoundsViolation` | `NativeProcessExecution` | `CodeExecution` |

The selected NVD record states buffer overflow, arbitrary execution and root identity. Root describes authority. The execution subtype needs independent evidence of native control within the affected user-mode process. Keep that distinction open. [Reference evidence](classification-notes.md#27-cve-2021-22894)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 28. CVE-2026-59310

| Shared | Prediction only | Reference only |
|---|---|---|
| `ResourcePathEscape` | `CodeExecution` | `AdministrativeAuthority`, `MessageControlInjection`, `OSCommandExecution`, `StoredStateModification`, `TrustedOutputSubstitution` |

The selected Broadcom material supports traversal and generic execution. Reference research describes additional changes to files, structured records, commands and trusted output under distinct variants. The generic result is understandable given the preserved profile. [Reference evidence](classification-notes.md#28-cve-2026-59310)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `7d6d773a8b874279:p3`, `nvd-description`.

### 29. CVE-2009-4324

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeLifetimeViolation`, `NativeProcessExecution` | — | `ProcessTermination` |

NVD and the saved findings focus on the lifetime defect and execution. Adobe separately documents a crash for the target. Retain the distinct termination effect. [Reference evidence](classification-notes.md#29-cve-2009-4324)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `2ecc733ec5952341:p1`, `nvd-description`.

### 30. CVE-2018-15961

| Shared | Prediction only | Reference only |
|---|---|---|
| `ExecutableContentIntake`, `LanguageRuntimeExecution` | `AdministrativeAuthority` | `OSCommandExecution`, `ResourcePathEscape`, `StoredStateModification` |

The saved Adobe bulletin is broad. Volexity ties a stored file at an unintended location and command execution to this flaw. Its case report does not establish the administrative authority inferred by the agent. [Reference evidence](classification-notes.md#30-cve-2018-15961)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `a91434c655be7cba:p1`, `nvd-description`.

### 31. CVE-2019-11001

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `OSCommandExecution`, `ShellSyntaxInjection` | — | — |

The NVD description gives both the shell interpretation boundary and root execution. Existing camera-application administration is a prerequisite. Agreement is supported. [Reference evidence](classification-notes.md#31-cve-2019-11001)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 32. CVE-2016-6366

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `NativeBoundsViolation`, `ProcessTermination` | `NativeProcessExecution` | `CodeExecution` |

Cisco separately documents overflow, full control and possible reload. The saved citation for native user-process execution assumes the runtime from the appliance. Keep the specific execution-context decision open. [Reference evidence](classification-notes.md#32-cve-2016-6366)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `81603a8a527489f4:p1`, `nvd-description`.

### 33. CVE-2021-36741

| Shared | Prediction only | Reference only |
|---|---|---|
| `StoredStateModification` | `ServiceCapacityDepletion` | `VulnerabilityMechanism` |

The Trend Micro row documents upload and its login prerequisite. The model cites an availability score for capacity depletion. That score does not describe the depletion mechanism. Retain the root fallback for this upload defect. [Reference evidence](classification-notes.md#33-cve-2021-36741)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `2edab85b9ab79cf2:p3`, `nvd-description`.

### 34. CVE-2015-1427

| Shared | Prediction only | Reference only |
|---|---|---|
| — | — | `ExecutionSandboxEscape`, `LanguageRuntimeExecution`, `OSCommandExecution`, `VulnerabilityMechanism` |

The investigator captured sandbox bypass and command execution; the root router twice failed its chunk contract and the final scan evaluated zero labels. The empty result cannot test whether the classifier understood those findings. [Reference evidence](classification-notes.md#34-cve-2015-1427)

Run record — partial, 0/92 labels evaluated. Evidence linked by findings includes `6d0fea51f646e790:p1`, `nvd-description`.

### 35. CVE-2020-15999

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeBoundsViolation`, `NativeSizeArithmeticFailure`, `ProcessTermination` | `NativeProcessExecution` | `ProtectedStateChange` |

The cited NVD passage establishes corruption and the selected primary passage explains the erroneous size and write. The missing state-change label is defensible. Independent campaign analysis confirms native renderer execution, supporting the agent's disputed label on stronger evidence. [Reference evidence](classification-notes.md#35-cve-2020-15999)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `23074ead81deb826:p3`, `nvd-description`.

### 36. CVE-2018-19943

| Shared | Prediction only | Reference only |
|---|---|---|
| `BrowserContentInjection`, `BrowserOriginExecution` | — | — |

QNAP identifies browser content injection and the corresponding origin context. The distinct command-execution advisory entry belongs to a different CVE. This is a useful correct control for attribution. [Reference evidence](classification-notes.md#36-cve-2018-19943)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `0b131419e5cb936e:p1`.

### 37. CVE-2022-3236

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `LanguageRuntimeExecution` | `ServerCodeInterpretation` | `CredentialRecovery`, `InterpretationFailure`, `OSCommandExecution`, `StoredStateModification`, `SystemDataDisclosure` |

The retained findings use the vendor's short code-injection description. Sophos separately links this target to the investigated appliance incident, including observed credential capture and changes to files. That supports the additional conditional effects. A particular source evaluator is unestablished. [Reference evidence](classification-notes.md#37-cve-2022-3236)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `8e44d9b945b35900:p1`, `nvd-description`.

### 38. CVE-2020-2506

| Shared | Prediction only | Reference only |
|---|---|---|
| — | `AdministrativeAuthority`, `PrivateDataDisclosure` | `AuthorityBoundaryBreach`, `IdentityAuthorityFailure`, `InformationDisclosure` |

QNAP describes improper access control, unspecified privilege gain and sensitive information. The saved facts do not narrow either effect to administration or private user records. Here the fixture's parent-level labels are more defensible. [Reference evidence](classification-notes.md#38-cve-2020-2506)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `ac0bb88ff800fb7f:p1`, `nvd-description`.

### 39. CVE-2023-29298

| Shared | Prediction only | Reference only |
|---|---|---|
| `OperationPermissionBypass` | `AdministrativeAuthority` | `AuthorityBoundaryBreach`, `InformationDisclosure`, `RequestInterpretationFailure` |

Rapid7 distinguishes reaching restricted administrator endpoints from performing authenticated administrative operations. It describes conditional disclosure and a routing/IP-filter discrepancy. Prefer the reference's broader authority result and keep separate-CVE execution out. [Reference evidence](classification-notes.md#39-cve-2023-29298)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `19dafcaab1073e17:p1`, `nvd-description`.

### 40. CVE-2026-64849

| Shared | Prediction only | Reference only |
|---|---|---|
| `OutboundRequestRedirection` | `PrivateDataDisclosure` | `CredentialRecovery`, `StateConsistencyFailure`, `SystemDataDisclosure`, `TenantNetworkBoundaryEscape` |

The retained NVD text already includes address re-resolution, redirected private destinations and returned system metadata. The vendor advisory additionally describes conditional access to credentials. Private business records are not the class demonstrated by metadata. [Reference evidence](classification-notes.md#40-cve-2026-64849)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `5a7d8bc5c15eec84:p1`, `nvd-description`.

### 41. CVE-2024-38475

| Shared | Prediction only | Reference only |
|---|---|---|
| `CodeExecution`, `ResourcePathEscape`, `SystemDataDisclosure` | — | — |

The selected NVD description supplies filesystem remapping, source disclosure and conditional execution. The generic execution family is appropriate because runtime depends on the configuration. [Reference evidence](classification-notes.md#41-cve-2024-38475)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `0377104e8cd7445d:p1`, `nvd-description`.

### 42. CVE-2026-8452

| Shared | Prediction only | Reference only |
|---|---|---|
| `NativeBoundsViolation` | `ProcessTermination`, `ServiceCapacityDepletion` | `ServiceDisruption` |

The target's Citrix row states overflow and denial of service but leaves the mode unspecified. Both predicted disruption children exceed that evidence. The reference's generic disruption parent is justified. [Reference evidence](classification-notes.md#42-cve-2026-8452)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 43. CVE-2025-27038

| Shared | Prediction only | Reference only |
|---|---|---|
| `ExecutionSandboxEscape`, `NativeLifetimeViolation` | `PrivilegedMachineExecution` | `NativeProcessExecution` |

The retained NVD line says graphics-driver corruption. The other recorded passage starts with a documentation shell. Google's CVE-specific account identifies native execution in the GPU user process and separates the kernel stage. Reject the unsupported kernel inference. [Reference evidence](classification-notes.md#43-cve-2025-27038)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 44. CVE-2022-43939

| Shared | Prediction only | Reference only |
|---|---|---|
| `OperationPermissionBypass` | `AttackerCapability` | `AdministrativeAuthority`, `RequestInterpretationFailure` |

The normalization discrepancy makes an otherwise administrator-only application operation reachable. Primary research separates the authentication/authorization boundary from a different-CVE code injection. The predicted capability root is too broad for that operation. [Reference evidence](classification-notes.md#44-cve-2022-43939)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `fef1d642d955d5cc:p1`.

### 45. CVE-2019-17558

| Shared | Prediction only | Reference only |
|---|---|---|
| `LanguageRuntimeExecution` | `ServerCodeInterpretation` | `ExecutableContentIntake`, `OSCommandExecution` |

NVD already describes a user-uploaded template and the trust restriction on rendering. That supports executable intake. The missing OS invocation is conditional. The separate interpretation label remains a taxonomy-boundary question because templates are intentionally executable. [Reference evidence](classification-notes.md#45-cve-2019-17558)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 46. CVE-2018-9206

| Shared | Prediction only | Reference only |
|---|---|---|
| `ExecutableContentIntake`, `LanguageRuntimeExecution`, `StoredStateModification` | `AdministrativeAuthority` | — |

The discoverer's disclosure supports uploaded active content, its storage and conditional PHP execution. The NVD record cited for elevated authority only reports upload. A service identity or root-equivalent action would need distinct evidence. [Reference evidence](classification-notes.md#46-cve-2018-9206)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 47. CVE-2021-26855

| Shared | Prediction only | Reference only |
|---|---|---|
| `OutboundRequestRedirection`, `ServicePeerImpersonation` | — | `AdministrativeAuthority`, `DelegatedAuthorityAbuse`, `IdentityProofBypass`, `PrivateDataDisclosure`, `RequestInterpretationFailure`, `StoredStateModification`, `UserAccountImpersonation` |

The retained profile covers redirection and service identity. The independent researchers distinguish same-CVE mailbox access, session/role conditions and mailbox operations from a different flaw used to write a webshell. Those distinctions explain the breadth of the expected set. [Reference evidence](classification-notes.md#47-cve-2021-26855)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `eea974d2f8be3342:p1`.

### 48. CVE-2024-3400

| Shared | Prediction only | Reference only |
|---|---|---|
| `AdministrativeAuthority`, `OSCommandExecution`, `ShellSyntaxInjection`, `StoredStateModification` | — | `ResourcePathEscape` |

Both compatible runs picked the same four labels. The vendor identifies the attacker-controlled file location as a distinct stage before command interpretation. The shared omission concerns path scope. [Reference evidence](classification-notes.md#48-cve-2024-3400)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `7613866b0e81623a:p1`, `8374fa151f930eb8:p1`.

### 49. CVE-2021-41773

| Shared | Prediction only | Reference only |
|---|---|---|
| — | — | `OSCommandExecution`, `ResourcePathEscape`, `SystemDataDisclosure` |

The saved NVD passage and findings already establish path normalization failure and conditional CGI execution. A root routing error left all labels unresolved. There is no basis to count this as an evidence-retrieval failure. [Reference evidence](classification-notes.md#49-cve-2021-41773)

Run record — partial, 0/92 labels evaluated. Evidence linked by findings includes `nvd-description`.

### 50. CVE-2019-19781

| Shared | Prediction only | Reference only |
|---|---|---|
| `OSCommandExecution`, `ResourcePathEscape`, `ShellSyntaxInjection` | `AdministrativeAuthority` | `LanguageRuntimeExecution`, `ServerCodeInterpretation`, `StoredStateModification` |

The retained findings concern directory traversal, XML content and execution. Reference research distinguishes persistent content changes, template evaluation and a separate command-execution variant. The saved justification for administrative authority relies on typical appliance control. [Reference evidence](classification-notes.md#50-cve-2019-19781)

Run record — classified, 92/92 labels evaluated. Evidence linked by findings includes `55ee9a4c8834c91b:p1`, `nvd-description`.
