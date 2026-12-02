# Security Tasks and Attacker Capabilities

This independent 92-node taxonomy combines vulnerability mechanisms with supported attacker
capabilities. Its task-oriented families connect to Web, Pwn, Crypto, Networking and Systems
practice and suggest remediation directions. It is independently authored rather than a CWE
crosswalk. The original design and research references are in [the proposal](taxonomy_proposal.md).

## Files

- `taxonomy.json`: 2 roots, 13 families and 77 leaves, with `most_specific` normalization.
- `expected-classification.json`: 50 researched cases in the existing fixtures' CVE order,
  with concise rationales, sources, schema version 1 and the matching taxonomy fingerprint.
- [classification-notes.md](classification-notes.md): the human-readable classification of every
  CVE, three concise bullets explicitly justifying every selected semantic ID with linked evidence,
  preconditions, exclusions, annotation-review decisions and a plain-language label key.

The benchmark contains 180 direct label selections, 48 multi-label cases and coverage of 49/92
nodes. It is not a coverage-complete or balanced sample of this taxonomy. A supported parent
is a valid answer when available information does not establish a child. The `VulnerabilityMechanism` root fallback
for generic upload and runtime sandbox failures documents limitations of the frozen design.

## Per-label evidence review (2026-11-13)

Rechecked all 50 cases against vendor/CNA statements and original technical evidence. Every
retained ID has a specific factual justification in the report's three bullets per CVE; the JSON
rationale contains the same three explanation lines and its sources match those cited in the report.
Five cases change: remove the unsupported shell-grammar claim for CVE-2021-27104; use the broader
`InterpretationFailure` for CVE-2022-40765 and CVE-2024-12686; remove `NativeProcessExecution`
for CVE-2022-3236 because launched ELF malware does not establish in-process native hijacking;
and remove `OSCommandExecution` for CVE-2018-9206 because the readable primary disclosure supports
PHP execution without establishing OS-process invocation. The report records each decision.

This removes five old selections and adds two supported parents: 183 becomes 180 selections.
The taxonomy's 92 definitions, hierarchy and fingerprint are unchanged. Source links were refreshed,
including correcting Trend Micro's CVE-2021-36741 bulletin to KA-0012213. These are reference
annotation corrections, not a live classifier run or an application behavior change.

## Evidence policy

The original definitions were frozen before annotation. The subsequent ambiguity revision below
intentionally changes the target meanings and remaps the existing evidence without adding new
vulnerability facts or optimizing agent scores. All independently supported labels are
selected, excluding selected ancestors of selected descendants. The existing expected labels
were research leads, not ground truth; new expectations were checked against online vendor,
CNA and original technical research. They are not CVEAgent predictions.

Conditional capabilities and explicitly attributed same-CVE exploitation outcomes can contribute
labels. These conditions remain in each case's explanation. A code-execution claim alone does
not establish every possible post-exploitation action. Separate-CVE chain effects and uncertain
CVE attribution are excluded. Application administrative authority and root inside a container
do not establish host-level authority or container escape.

This tests transfer to custom definitions under the existing research pipeline. NVD CWE context
and public vulnerability information remain available; this is not a contamination-free benchmark.
No runtime code, prompts or original flat/hierarchical/hybrid fixtures were changed for this revision.

## Ambiguity revision (2026-11-12)

Six merge groups reduce the original 100 nodes to 92: 64 mechanism nodes and 28 capability nodes.
These merges preserved the remaining parent relationships. The subsequent semantic-ID revision
below replaces the remaining numbered IDs without changing those relationships.
The JSON schema is unchanged. The fingerprint changes because definitions are part of the target
contract; old expectations must not be scored against the revised taxonomy.

| Original numbered IDs | Current semantic ID | Combined meaning |
| --- | --- | --- |
| `M3.1`, `M3.3` | `ResourcePathEscape` | Resource-path containment failures, including normalization disagreement |
| `M5.3`, `M5.8` | `RequestInterpretationFailure` | Communication interpretation and authority failures |
| `M6.5`, `M6.6` | `CryptoVerificationFailure` | Cryptographic authenticity, identity and verification failures |
| `M7.1`, `M7.2`, `M7.4` | `StateConsistencyFailure` | Inconsistent concurrent, check/use or cached state |
| `I1.1`, `I1.5` | `PrivateDataDisclosure` | Private application data and communications disclosure |
| `I2.1`, `I2.2`, `I2.3` | `StoredStateModification` | Stored-data, filesystem and configuration modification |

The merge-only projection changes labels for 17 CVEs and removes three duplicate selections.
All 50 cases were checked against the clarified definitions; no additional label additions or
removals were necessary. CVE order, source lists, preconditions and technical facts are preserved.
This is an intentional taxonomy revision, so the original frozen-definition equality check is
replaced by equality with the updated design document.

The original fingerprint was
`1e59445abcf44ed858b22a8651a14a4081244974031ec7360910891061da436c`.
The ambiguity-revision fingerprint was
`3a5ec3cf8a5fada4148f981d3b405ded6c14812dffb292b740144190d40b85f6`.

### Family review

Overlap alone does not require a merge. Different causes in a supported chain, or separately
established capabilities, remain multi-label. Missing source detail is handled by parent fallback
rather than guessing a leaf or deleting an otherwise useful distinction.

| Family | Review outcome |
| --- | --- |
| InterpretationFailure: interpreted behavior | Retain query, shell, argument, expression, browser, object-restoration, file-intake and message-control boundaries. Distinguish executable file intake from component lookup or installation. |
| IdentityAuthorityFailure: identity/authority | Retain proof, lifecycle, context, ownership, role, browser-intent, delegation and recovery distinctions. Clarify invalidated credentials versus stale decisions, and independent ownership versus operation checks. |
| ResourceBindingFailure: resource binding | Merge direct/aliased path escapes. Retain link indirection, inclusion, embedded references and recycled handles. Ordinary file reads do not independently prove file inclusion. |
| NativeSafetyFailure: native safety | Retain bounds, lifetime, arithmetic, representation, initialization, pointer, formatting and transient-execution distinctions. Arithmetic and bounds require separate facts; a crash does not identify either. |
| CommunicationFailure: communication | Merge authority/content interpretation. Keep framing, outbound requests, state transitions, response correlation, cache identity and peer validation distinct. |
| CryptographicFailure: crypto/secrets | Merge authenticity and identity-verification checks. Retain weak constructions, randomness, exposed keys, key lifecycle, oracles and missing encryption. A valid token used in the wrong application context does not alone prove a cryptographic defect. |
| StateResourceFailure: state/resources | Merge check/use, concurrent accounting and stale decisions. Retain sequential workflow rules, cross-request state, per-operation amplification and resource-release/progress failures. |
| OperationalTrustFailure: operational trust | Retain component lookup, artifact admission, maintenance exposure, default secrets, published material, isolation policy and configuration admission. Make the loading/intake/installation stages explicit. |
| InformationDisclosure: disclosure | Merge private records and communications. Keep system/runtime internals and the two secret classes distinct by content, not storage medium. |
| ProtectedStateChange: modification | Merge records, files and configuration. Retain trusted-origin outputs and physical/control changes when their additional effects are established. Unspecified native writes remain at ProtectedStateChange. |
| CodeExecution: execution | Retain native process execution, OS invocation, language-runtime behavior, browser-origin execution and privileged machine contexts. Mere native implementation of a launched program is not an additional native-execution primitive. |
| AuthorityBoundaryBreach: authority/isolation | Retain account, administrative, execution-boundary, tenant/network and peer-identity capabilities. State application/container/system scope explicitly. |
| ServiceDisruption: disruption | Retain termination, blocked progress, capacity loss, communication loss and physical-function interruption; generic DoS stays at the parent. |

## Semantic IDs (2026-11-12)

All 92 current IDs use concise PascalCase concepts, matching the existing fixture convention.
The hierarchy is defined by explicit `parent` fields, not by punctuation, ID prefixes or string
length. Every edge, node order, display name and definition meaning is preserved. Definitions
only replaced their ID cross-references; at the time of that rename the 50-case selections and
evidence were unchanged. The subsequent evidence review above corrects the reference annotations.

Each of the 13 family parents remains a general case of its children: interpretation, identity
and authority, resource binding, native safety, communication, cryptography, state/resources,
and operational trust are mechanism families; disclosure, state change, execution, authority
boundaries and disruption are capability families. Root IDs are `VulnerabilityMechanism` and
`AttackerCapability`. These are semantic supersets, not additional required leaf selections.

Mechanism and capability IDs remain distinct even when related, such as `CryptoKeyExposure`
versus `CryptoSecretRecovery`. Naming the concept does not change the evidence requirements or
derive the taxonomy from CWE. Classification/routing still uses the same unchanged application.

Old saved results retain their original taxonomy identity. Use the updated expected JSON with
the updated taxonomy; there is no runtime compatibility alias or silent persisted-result rewrite.
The current fingerprint is `91ea498d49263376ceef7682481d2a19aa3617a8772f6d6483695d05eac58ef0`.

| Previous ID | Semantic ID | Parent semantic ID |
| --- | --- | --- |
| `M` | `VulnerabilityMechanism` | Root |
| `M1` | `InterpretationFailure` | `VulnerabilityMechanism` |
| `M1.1` | `QueryStructureInjection` | `InterpretationFailure` |
| `M1.2` | `ShellSyntaxInjection` | `InterpretationFailure` |
| `M1.3` | `ProgramOptionInjection` | `InterpretationFailure` |
| `M1.4` | `ServerCodeInterpretation` | `InterpretationFailure` |
| `M1.5` | `BrowserContentInjection` | `InterpretationFailure` |
| `M1.6` | `UnsafeObjectRestoration` | `InterpretationFailure` |
| `M1.7` | `ExecutableContentIntake` | `InterpretationFailure` |
| `M1.8` | `MessageControlInjection` | `InterpretationFailure` |
| `M2` | `IdentityAuthorityFailure` | `VulnerabilityMechanism` |
| `M2.1` | `IdentityProofBypass` | `IdentityAuthorityFailure` |
| `M2.2` | `InvalidatedSessionReuse` | `IdentityAuthorityFailure` |
| `M2.3` | `ProofContextMismatch` | `IdentityAuthorityFailure` |
| `M2.4` | `ObjectScopeBypass` | `IdentityAuthorityFailure` |
| `M2.5` | `OperationPermissionBypass` | `IdentityAuthorityFailure` |
| `M2.6` | `BrowserIntentBypass` | `IdentityAuthorityFailure` |
| `M2.7` | `DelegatedAuthorityAbuse` | `IdentityAuthorityFailure` |
| `M2.8` | `RecoveryProofBypass` | `IdentityAuthorityFailure` |
| `M3` | `ResourceBindingFailure` | `VulnerabilityMechanism` |
| `M3.1` | `ResourcePathEscape` | `ResourceBindingFailure` |
| `M3.2` | `ResourceLinkRedirection` | `ResourceBindingFailure` |
| `M3.4` | `LocalContentInclusion` | `ResourceBindingFailure` |
| `M3.5` | `EmbeddedReferenceEscape` | `ResourceBindingFailure` |
| `M3.6` | `RecycledHandleBinding` | `ResourceBindingFailure` |
| `M4` | `NativeSafetyFailure` | `VulnerabilityMechanism` |
| `M4.1` | `NativeBoundsViolation` | `NativeSafetyFailure` |
| `M4.2` | `NativeLifetimeViolation` | `NativeSafetyFailure` |
| `M4.3` | `NativeSizeArithmeticFailure` | `NativeSafetyFailure` |
| `M4.4` | `NativeTypeConfusion` | `NativeSafetyFailure` |
| `M4.5` | `UninitializedNativeState` | `NativeSafetyFailure` |
| `M4.6` | `InvalidPointerDereference` | `NativeSafetyFailure` |
| `M4.7` | `NativeFormatMisuse` | `NativeSafetyFailure` |
| `M4.8` | `TransientExecutionLeak` | `NativeSafetyFailure` |
| `M5` | `CommunicationFailure` | `VulnerabilityMechanism` |
| `M5.1` | `OutboundRequestRedirection` | `CommunicationFailure` |
| `M5.2` | `MessageFramingDisagreement` | `CommunicationFailure` |
| `M5.3` | `RequestInterpretationFailure` | `CommunicationFailure` |
| `M5.4` | `ProtocolStateViolation` | `CommunicationFailure` |
| `M5.5` | `ResponseBindingFailure` | `CommunicationFailure` |
| `M5.6` | `CacheContextCollision` | `CommunicationFailure` |
| `M5.7` | `NetworkPeerTrustFailure` | `CommunicationFailure` |
| `M6` | `CryptographicFailure` | `VulnerabilityMechanism` |
| `M6.1` | `WeakCryptoConstruction` | `CryptographicFailure` |
| `M6.2` | `RandomnessNonceMisuse` | `CryptographicFailure` |
| `M6.3` | `CryptoKeyExposure` | `CryptographicFailure` |
| `M6.4` | `CryptoKeyScopeViolation` | `CryptographicFailure` |
| `M6.5` | `CryptoVerificationFailure` | `CryptographicFailure` |
| `M6.7` | `CryptographicOracle` | `CryptographicFailure` |
| `M6.8` | `MissingDataEncryption` | `CryptographicFailure` |
| `M7` | `StateResourceFailure` | `VulnerabilityMechanism` |
| `M7.1` | `StateConsistencyFailure` | `StateResourceFailure` |
| `M7.3` | `WorkflowInvariantFailure` | `StateResourceFailure` |
| `M7.5` | `CrossRequestStateMixing` | `StateResourceFailure` |
| `M7.6` | `InputWorkAmplification` | `StateResourceFailure` |
| `M7.7` | `ResourceLifecycleFailure` | `StateResourceFailure` |
| `M8` | `OperationalTrustFailure` | `VulnerabilityMechanism` |
| `M8.1` | `UntrustedComponentSelection` | `OperationalTrustFailure` |
| `M8.2` | `UntrustedArtifactAdmission` | `OperationalTrustFailure` |
| `M8.3` | `MaintenanceSurfaceExposure` | `OperationalTrustFailure` |
| `M8.4` | `PredictableAccessSecrets` | `OperationalTrustFailure` |
| `M8.5` | `PrivateMaterialPublication` | `OperationalTrustFailure` |
| `M8.6` | `IsolationPolicyFailure` | `OperationalTrustFailure` |
| `M8.7` | `UntrustedPolicyAdmission` | `OperationalTrustFailure` |
| `I` | `AttackerCapability` | Root |
| `I1` | `InformationDisclosure` | `AttackerCapability` |
| `I1.1` | `PrivateDataDisclosure` | `InformationDisclosure` |
| `I1.2` | `SystemDataDisclosure` | `InformationDisclosure` |
| `I1.3` | `CredentialRecovery` | `InformationDisclosure` |
| `I1.4` | `CryptoSecretRecovery` | `InformationDisclosure` |
| `I2` | `ProtectedStateChange` | `AttackerCapability` |
| `I2.1` | `StoredStateModification` | `ProtectedStateChange` |
| `I2.4` | `TrustedOutputSubstitution` | `ProtectedStateChange` |
| `I2.5` | `PhysicalStateModification` | `ProtectedStateChange` |
| `I3` | `CodeExecution` | `AttackerCapability` |
| `I3.1` | `NativeProcessExecution` | `CodeExecution` |
| `I3.2` | `OSCommandExecution` | `CodeExecution` |
| `I3.3` | `LanguageRuntimeExecution` | `CodeExecution` |
| `I3.4` | `BrowserOriginExecution` | `CodeExecution` |
| `I3.5` | `PrivilegedMachineExecution` | `CodeExecution` |
| `I4` | `AuthorityBoundaryBreach` | `AttackerCapability` |
| `I4.1` | `UserAccountImpersonation` | `AuthorityBoundaryBreach` |
| `I4.2` | `AdministrativeAuthority` | `AuthorityBoundaryBreach` |
| `I4.3` | `ExecutionSandboxEscape` | `AuthorityBoundaryBreach` |
| `I4.4` | `TenantNetworkBoundaryEscape` | `AuthorityBoundaryBreach` |
| `I4.5` | `ServicePeerImpersonation` | `AuthorityBoundaryBreach` |
| `I5` | `ServiceDisruption` | `AttackerCapability` |
| `I5.1` | `ProcessTermination` | `ServiceDisruption` |
| `I5.2` | `ExecutionProgressBlock` | `ServiceDisruption` |
| `I5.3` | `ServiceCapacityDepletion` | `ServiceDisruption` |
| `I5.4` | `NetworkCommunicationLoss` | `ServiceDisruption` |
| `I5.5` | `PhysicalFunctionDisruption` | `ServiceDisruption` |

## Using the fixture

The existing CLI accepts the new pair without application changes. For example, with sufficient
configured model/search budget and credentials:

```sh
uv run cve-agent \
  --taxonomy fixtures/security_tasks/taxonomy.json \
  --validate fixtures/security_tasks/expected-classification.json \
  CVE-2021-27103 CVE-2024-27443
```

Markdown documentation is not sent to classification. The JSON label descriptions contain the
actual definitions. The count of 92 nodes alone does not determine request count or scanning
strategy; configured budgets and serialized definitions affect that choice.

Research was reviewed on 2026-11-11–2026-11-12. No live CVEAgent evaluation or exploit execution
was performed. These expected answers remain reviewable annotations rather than a claim of
infallible ground truth.
