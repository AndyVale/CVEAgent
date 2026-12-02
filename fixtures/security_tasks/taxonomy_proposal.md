# Security Tasks and Attacker Capabilities: taxonomy proposal

Status: reviewed taxonomy design, ambiguity revision 2026-11-12. This document describes the 92
nodes in the accompanying executable taxonomy. No application changes are required or proposed.

Revision note (2026-11-12): six approved merge groups reduce the original 100-node design to
92 nodes. [taxonomy.json](taxonomy.json) and the [50-case report](classification-notes.md) use the
revised definitions. The [fixture README](security_tasks_readme.md) records the retired-ID mapping.

## Design decisions

The intended use is explaining CVEs and the corresponding remediation. The hierarchy separates
what failed from the capabilities exploitation provides. It covers web/API, native software,
operating systems, networking, cryptography, cloud infrastructure and embedded devices.

The user selected:

- Reduce ambiguity while remaining above 80 total nodes, including parents.
- Separate mechanism and impact branches, retaining useful CTF connections.
- Supported attacker capabilities, including conditional capabilities with established preconditions;
  exploitation in the wild is not required.
- Selectable internal nodes when the evidence cannot support a more specific child.
- A manageable set of custom distinctions, with familiar terminology and no CWE-derived structure.
- The existing investigation and classification pipeline, unchanged.

This design contains exactly 92 nodes: 2 roots, 13 families and 77 leaves. Maximum depth
is three nodes, counting the root. The semantic IDs below name concepts; explicit parent references define ancestry;
they are not CWE identifiers or proposed crosswalks. There is no additional universal root.

| Branch | Root | Families | Leaves | Total |
| --- | ---: | ---: | ---: | ---: |
| Mechanisms | 1 | 8 | 55 | 64 |
| Impacts / supported capabilities | 1 | 5 | 22 | 28 |
| Total | 2 | 13 | 77 | 92 |

CTF disciplines are orientation tags in this document, not additional nodes or prerequisites for
classification. A networking flaw in an embedded device need not resemble a particular challenge.
Reversing and forensics remain ways of finding evidence rather than alleged causes of a CVE.

## Research basis

The organization below is an independently authored design judgment informed by these sources.
None supplies or endorses this independently authored 92-node taxonomy.

| Primary source | Relevant contribution to this design |
| --- | --- |
| [picoCTF Primer](https://primer.picoctf.org/) | Practical foundations across web exploitation, binary exploitation, cryptography, networks and forensic analysis. |
| [PortSwigger Academy topics](https://portswigger.net/web-security/all-topics) | Concrete web testing tasks involving interpreters, authorization, requests, caches, races and business logic. |
| [OWASP WSTG v4.2](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/) | Coverage of identity, authorization, sessions, input, cryptography and deployment testing. |
| [pwn.college software exploitation](https://pwn.college/software-exploitation/) and [system security](https://pwn.college/system-security/) | Native exploitation, allocators, kernels, sandboxing, races and machine-state boundaries. |
| [CryptoHack challenges](https://cryptohack.org/challenges/) | Symmetric and public-key cryptography, hashes and cryptography in web contexts. |
| [OWASP CI/CD risks](https://owasp.org/projects/top-10-cicd-security-risks) | Dependency selection, pipeline execution, credentials and artifact integrity. |
| [OWASP IoT firmware-update tests](https://github.com/OWASP/owasp-istg/blob/main/src/03_test_cases/firmware/firmware_update_mechanism.md) | Embedded update mechanisms as an explicit coverage check. |
| [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document) | A check on confidentiality, integrity, availability and effects outside the vulnerable system; no mapping from scores to labels. |

The mechanism families are phrased as security tasks because they suggest a repair. The leaves
describe observable technical failures. Standard terms appear as examples where useful, but the
hierarchy is not obtained by renaming CWE entries or following CWE parent relationships.

## Evidence and selection policy

These rules belong in the eventual taxonomy descriptions and fixture documentation, not in a
change to the investigator or classifier.

1. A mechanism label requires a vulnerability-specific description of the failed boundary or
   behavior. An associated CWE or its general definition alone is insufficient.
2. An impact label requires an established attacker capability. An advisory saying that a crafted
   request permits service-account command execution can support that capability without a live
   demonstration. The required configuration, access and other conditions remain part of the finding.
3. Neither mechanism nor impact implies the other automatically. Command injection does not prove
   root access; a crash does not prove memory corruption; disclosure of a token does not by itself
   prove successful impersonation. A supported consequence of a known capability may be selected
   only when its necessary conditions are also established.
4. Select every independently supported leaf. Use an internal node when its own definition is
   supported and no child is established; otherwise omit that branch. Do not require a fixed number
   of mechanism or impact labels.
5. Use the existing `most_specific` policy: suppress selected ancestors of selected descendants.
   Families and roots must be semantic supersets of their descendants. Unknown specifics do not
   justify choosing a familiar child.
6. Siblings are not necessarily exclusive. Multiple labels must convey distinct supported facts,
   not speculative steps or repetitions of the same fact at different wording. Explicit exclusions
   below distinguish common near-neighbors.
7. Remote/local reachability, privileges required, user interaction, affected product and deployment
   conditions stay in the findings. They do not multiply this hierarchy into every possible combination.
8. The eventual self-contained JSON descriptions must include applicable boundaries. Runtime
   classification does not read this Markdown document or the CTF/remediation annotations.

## VulnerabilityMechanism — Vulnerability mechanisms

A defect or violated security assumption that explains how attacker influence crosses a
boundary, changes protected behavior, or defeats a resource guarantee. This root can be
selected for an established mechanism outside the named families; a generic impact alone is
insufficient.

### InterpretationFailure — Keep supplied data separate from interpreted behavior

Untrusted application data supplies syntax, directives or active object/content behavior
beyond the intended literal-data role. Native format-argument memory access is placed in
NativeFormatMisuse.

CTF connection: Web, with some Pwn and reversing tasks. Repair direction: structured APIs,
literal binding, inert data formats and separation of accepted content from executable content.

- **QueryStructureInjection — Data changes query structure.** Input supplies operators, clauses or expressions to a database, directory or document query; SQL, NoSQL and XPath are examples, not separate leaves.
- **ShellSyntaxInjection — Data becomes shell syntax.** Input supplies command separators, substitutions or equivalent shell grammar. Merely selecting program arguments is ProgramOptionInjection.
- **ProgramOptionInjection — Data becomes program options.** A value changes a command-line program's options or argument interpretation without requiring shell grammar.
- **ServerCodeInterpretation — Data becomes server-side code or expressions.** A source evaluator, expression engine or template runtime evaluates attacker-controlled structure; browser code is BrowserContentInjection.
- **BrowserContentInjection — Data becomes browser-active content.** Input becomes executable script or active markup in a trusted web origin; inert text rendering is insufficient.
- **UnsafeObjectRestoration — Restored objects trigger attacker-selected behavior.** Reconstructing serialized objects invokes dangerous types, hooks or object graphs; merely decoding inert JSON is insufficient.
- **ExecutableContentIntake — Accepted files acquire an executable role.** Uploaded or imported file content is subsequently handled as code or active content contrary to the intake trust/non-execution policy. Require the file-content-to-execution step, not merely file creation. Selection of an existing executable component is UntrustedComponentSelection; package or firmware admission at installation/update is UntrustedArtifactAdmission.
- **MessageControlInjection — Data changes message control fields.** Separators or control characters create or alter headers, records or directives in a structured message; disagreements between legitimate parsers are CommunicationFailure.

### IdentityAuthorityFailure — Bind actions to the correct identity and authority

Identity proof, session binding, permission checks or delegation fail to constrain an action
to the intended principal and authority. A memory flaw producing a privileged outcome is not
enough without evidence of one of these authority-check failures.

CTF connection: Web and Systems. Repair direction: complete identity verification, scoped sessions,
server-side permission checks, intent validation and constrained delegation.

- **IdentityProofBypass — Ordinary authentication accepts inadequate proof.** A normal login or service-authentication path admits an identity despite missing or invalid proof; recovery/enrollment is RecoveryProofBypass.
- **InvalidatedSessionReuse — Authentication state survives invalidation.** A session or credential remains usable after the relevant logout, revocation or invalidation event. The failed lifecycle rule concerns the authentication state itself. A cached permission or policy decision outliving its justification belongs to StateConsistencyFailure; missing information about expiry is insufficient.
- **ProofContextMismatch — Valid proof is accepted in the wrong context.** A token or assertion is accepted for the wrong account, service, audience or authentication transaction, despite being valid elsewhere.
- **ObjectScopeBypass — Object access ignores ownership or scope.** A caller selects another principal's protected record or logical object without the required ownership or object-scope authorization. Merely reaching a role-restricted operation is OperationPermissionBypass; select both only when the source independently establishes both the object-scope and operation/field permission failures.
- **OperationPermissionBypass — Actions or protected fields ignore permission.** An operation, role change or protected-field assignment is allowed without required function- or field-level authority. Object ownership or object-scope failure alone is ObjectScopeBypass. A caller reaching a protected operation does not by itself establish creation of an authenticated identity under IdentityProofBypass.
- **BrowserIntentBypass — Browser-carried authority lacks user intent.** Ambient browser credentials authorize an attacker-induced action without the required request-origin or intent protection; cross-site request forgery is the usual example.
- **DelegatedAuthorityAbuse — Delegated authority exceeds the requester's rights.** A service or privileged intermediary uses its own authority for a requester without enforcing the requester's permitted scope; ambient browser intent is BrowserIntentBypass.
- **RecoveryProofBypass — Recovery or enrollment substitutes weaker proof.** Password reset, recovery, account linking or enrollment lets an attacker establish another principal's identity using an inadequate proof path.

### ResourceBindingFailure — Keep resource names bound to intended resources

A path, reference, inclusion target or resource handle resolves beyond its intended resource
scope or to a different resource than its validated binding. Logical record-ownership checks
belong to ObjectScopeBypass.

CTF connection: Web, Systems and forensic investigation. Repair direction: canonical resolution,
directory-relative APIs, constrained reference loading and binding handles to resource identity.

- **ResourcePathEscape — Resource paths escape their permitted scope.** An attacker-supplied path selects a filesystem location outside its permitted directory or resource root through traversal, absolute paths, aliases, or differences in case, encoding, separators or normalization between validation and use. Require a resource-location escape; URL routing or authority interpretation without that escape belongs to RequestInterpretationFailure. Link-only redirection and recycled handles remain ResourceLinkRedirection and RecycledHandleBinding.
- **ResourceLinkRedirection — Link indirection redirects resource access.** A symbolic link, mount or equivalent indirection makes an otherwise acceptable name resolve to a forbidden target.
- **LocalContentInclusion — Inclusion selects unintended local content.** An input-controlled inclusion selector incorporates or loads an unintended existing local file as application code, a template or part of composite content without sufficient selection restrictions. Ordinary file reading or downloading alone is insufficient. A directory escape is not required; a separately established resource-root escape also supports ResourcePathEscape.
- **EmbeddedReferenceEscape — Embedded references reach unintended resources.** References embedded inside a parsed document or structured input resolve protected local or remote resources; external entities are one example, not a required format. Identify the embedded-reference resolution step rather than merely a directly supplied path or URL. A separately established unintended outbound request can also support OutboundRequestRedirection.
- **RecycledHandleBinding — A reused handle names a replacement resource.** An invalidated or recycled descriptor, handle or logical identifier resolves to a different resource; invalid native-memory lifetime is NativeLifetimeViolation.

### NativeSafetyFailure — Preserve native value, memory and machine-state safety

Native operations violate the validity of bounds, lifetimes, representations, pointers or
machine-state isolation. A reported crash or code-execution impact alone does not establish
this family.

CTF connection: Pwn and Reversing. Repair direction: memory-safe operations, checked sizes,
correct ownership, initialized representations and appropriate machine-state isolation.

- **NativeBoundsViolation — Access extends outside a live object's bounds.** An operation reads or writes beyond the authorized extent of a live native object. Require the bounds violation itself, not merely a crash or generic memory-corruption claim. A separately established arithmetic or representation defect may also support NativeSizeArithmeticFailure or NativeTypeConfusion; read/write capabilities are evaluated independently under AttackerCapability.
- **NativeLifetimeViolation — Operations violate object lifetime.** Native memory is used after release or released again after its ownership has ended; a stale non-memory handle is RecycledHandleBinding.
- **NativeSizeArithmeticFailure — Size arithmetic invalidates native access assumptions.** Overflow, truncation or signedness changes a size, allocation or index relationship and produces an unsafe native operation. Identify the arithmetic/conversion defect; a bounds violation alone does not prove it. Independently documented out-of-bounds access also supports NativeBoundsViolation.
- **NativeTypeConfusion — A value is used as the wrong native representation.** Incompatible object types, layouts or tags are consumed as if valid; inert application-level type conversion is insufficient.
- **UninitializedNativeState — Uninitialized native state is consumed.** An operation uses or reveals native fields or storage whose required initialization has not occurred; cross-request application state is CrossRequestStateMixing.
- **InvalidPointerDereference — A missing or invalid pointer is dereferenced.** Native code dereferences an absent/null or otherwise concretely invalid pointer because a required existence or address-validity check fails. An identified bounds, lifetime, representation, initialization or size-arithmetic defect uses its corresponding mechanism instead. Generic memory corruption or a crash alone does not establish pointer invalidity.
- **NativeFormatMisuse — Format directives expose native arguments or writes.** Attacker-controlled formatting directives consume unintended native arguments or direct memory writes; ordinary string templating is insufficient.
- **TransientExecutionLeak — Transient execution crosses a machine-state boundary.** Speculative or transient operations expose data through observable machine state despite architectural access restrictions; ordinary cryptographic timing oracles are CryptographicOracle.

### CommunicationFailure — Make requests and peers agree on communication meaning

Request destinations, message interpretations, cache identities, peer bindings or protocol
states fail to preserve the intended communication boundary. A system being network-accessible
is insufficient.

CTF connection: Web and Networking. Repair direction: consistent parsing, validated destinations,
complete cache keys, authenticated peers and explicit protocol state machines.

- **OutboundRequestRedirection — The service follows an attacker-selected destination.** A request causes a trusted component to initiate unintended outbound communication; an open redirect alone does not establish server-side communication.
- **MessageFramingDisagreement — Participants disagree on message boundaries.** A proxy, frontend or backend consumes a different request/response boundary, permitting smuggling or desynchronization.
- **RequestInterpretationFailure — Request interpretation or authority violates communication boundaries.** Request host, origin, authority or routing fields are trusted incorrectly, or validation and consumption disagree on decoding, media type or normalization, defeating the intended communication policy. This includes destination-authority confusion and content-interpretation discrepancies. Message-boundary disagreement is MessageFramingDisagreement, a filesystem path escape is ResourcePathEscape, and an unintended outbound request without an interpretation or authority defect is OutboundRequestRedirection.
- **ProtocolStateViolation — Protocol state accepts an invalid transition.** A peer message is accepted in a connection or handshake state where it should not be; application business workflows are WorkflowInvariantFailure.
- **ResponseBindingFailure — Responses are bound to the wrong request or peer.** Correlation, transaction identifiers or reply matching permit a message to be accepted for a different outstanding request.
- **CacheContextCollision — Cache identity merges different security contexts.** Cache keys, storage decisions or retrieval rules share attacker-controlled or private responses across requests that must remain distinct.
- **NetworkPeerTrustFailure — An untrusted network source is treated as an authorized peer.** Address, routing or discovery assertions substitute for required peer/source validation; specific cryptographic verification failures also require their own evidence.

### CryptographicFailure — Preserve cryptographic and secret-protection guarantees

Cryptographic choices, operation inputs, verification, key handling or protection boundaries
fail to provide their required confidentiality, authenticity or identity guarantees.

CTF connection: Crypto, with Web and Reversing overlap. Repair direction: suitable primitives,
correct uniqueness and verification, protected secrets and context-bound key use.

- **WeakCryptoConstruction — Primitive strength or parameters are inadequate.** The selected construction, key size or work factor cannot provide its required protection; misuse of an otherwise suitable construction uses a more specific leaf below.
- **RandomnessNonceMisuse — Randomness or uniqueness assumptions fail.** Predictable entropy or repeated nonces, IVs or other required-unique values defeat the cryptographic operation's guarantees.
- **CryptoKeyExposure — Secret key material is accessible outside its intended boundary.** Embedded, stored, logged or exported key material is recoverable by an unauthorized party; non-key default passwords belong to PredictableAccessSecrets.
- **CryptoKeyScopeViolation — Key use exceeds its intended context or lifetime.** A key is accepted or reused across purposes, principals or validity periods that required separation or retirement.
- **CryptoVerificationFailure — Cryptographic authenticity or identity checks fail.** Protected data, tokens or peer identities are accepted without required integrity, cryptographic context binding, signature, certificate-chain, name or attestation checks. Require the omitted cryptographic protection or verification step. Acceptance of otherwise valid identity proof in the wrong application context is ProofContextMismatch unless a cryptographic binding or verification defect is independently established; an artifact-installation boundary is evaluated separately under UntrustedArtifactAdmission.
- **CryptographicOracle — An operation exposes a cryptographic oracle.** Errors, timing, validity responses or partial results reveal information useful for recovering protected cryptographic data; a generic observable delay is insufficient.
- **MissingDataEncryption — Data crosses a boundary without required encryption.** Sensitive data is stored or transmitted in recoverable plaintext where cryptographic confidentiality is required; encryption with exposed keys is CryptoKeyExposure.

### StateResourceFailure — Keep sequences, shared state and resource use within invariants

Operations violate temporal, workflow, state-separation or resource-accounting guarantees.
This family requires the failed invariant, not merely a denial-of-service or privilege
outcome.

CTF connection: Systems, Web business logic and Networking. Repair direction: atomic transactions,
explicit state transitions, scoped state, bounded work, quotas and reliable release/progress.

- **StateConsistencyFailure — Protected actions use inconsistent or stale state.** Validation and the protected action fail to remain consistent: a checked resource or condition changes before use, concurrent operations defeat a one-use or accounting rule, or a cached authorization, policy or configuration decision outlives the state that justified it. Identify the failed consistency invariant and the intervening change, interleaving or stale decision. Continued acceptance of an invalidated authentication credential itself is InvalidatedSessionReuse; sequential business-rule failures without stale or concurrent state are WorkflowInvariantFailure.
- **WorkflowInvariantFailure — Workflow accepts forbidden states or values.** Ordered steps, quantities or business constraints permit a protected state that the application's rules prohibit; protocol handshakes are ProtocolStateViolation.
- **CrossRequestStateMixing — Application state crosses request or principal boundaries.** Reused application objects, buffers or connection state carry another operation's data or authority into a new context; uninitialized native storage is UninitializedNativeState.
- **InputWorkAmplification — Small inputs cause unbounded or disproportionate work.** Attacker-controlled input causes unbounded or disproportionate computation, allocation, recursion, output or repeated work within an operation, beyond its intended work limit. Resource retention from missing release or stalled progress is ResourceLifecycleFailure; repeated requests alone do not establish per-operation amplification.
- **ResourceLifecycleFailure — Resource lifecycle fails to release or make progress.** An attacker-reachable resource lifecycle fails to release retained resources or make progress, such as a leak, deadlock or stalled cleanup. Distinguish this from input-driven work amplification under InputWorkAmplification. A direct invalid-pointer crash is not this mechanism.

### OperationalTrustFailure — Admit only intended code, configuration and operational exposure

Installation, loading, configuration or shipped deployment defaults give untrusted material
or actors operational trust that the product's security model should withhold. This is not a
generic category for every vulnerable deployment, third-party component or missing patch.

CTF connection: Systems, Reversing and supply-chain challenges; also cloud and embedded testing.
Repair direction: constrained loading, authenticated updates, safe defaults, private operational
interfaces, least-privilege isolation and separation of untrusted inputs from control configuration.

- **UntrustedComponentSelection — Component selection trusts an attacker-controlled candidate.** Loading-time lookup of a module, library, executable, plugin or dependency selects an attacker-controlled candidate outside the intended trusted resolution set. Identify the component-resolution decision. File-content intake is ExecutableContentIntake and package/firmware installation admission is UntrustedArtifactAdmission; select multiple labels only for separately established stages.
- **UntrustedArtifactAdmission — Installation or update admits an untrusted artifact.** At installation or update, a build output, package or firmware image is admitted without its required origin, integrity or version/rollback assurance. This is the artifact-admission decision rather than ordinary runtime component lookup (UntrustedComponentSelection) or executable uploaded content (ExecutableContentIntake). A cryptographic defect also needs independent evidence for CryptoVerificationFailure.
- **MaintenanceSurfaceExposure — Maintenance functionality is exposed to unintended callers.** Debug, diagnostic, provisioning or management functions are reachable through an unsafe product default or exposure rule.
- **PredictableAccessSecrets — Shipped access secrets are shared or predictable.** Default, fixed or product-wide credentials permit access that should require a distinct protected secret; cryptographic keys are CryptoKeyExposure.
- **PrivateMaterialPublication — Deployment publishes private operational material.** Product packaging, storage policy or serving configuration exposes backups, runtime files or other material intended to remain private.
- **IsolationPolicyFailure — Isolation policy grants unintended host or device access.** Sandbox, container, hypervisor or device-access configuration exposes forbidden operations or resources; a runtime memory defect alone is insufficient.
- **UntrustedPolicyAdmission — Untrusted configuration input becomes privileged policy.** A configuration import, integration or automation path accepts attacker-controlled control settings without the required trust restriction; executable text evaluation also needs evidence for InterpretationFailure.

## AttackerCapability — Supported attacker capabilities

An established capability to observe, change, execute, acquire authority or disrupt
something protected. Capabilities may be conditional, but the necessary conditions must be
stated and supported. This root is valid for a concrete security capability outside the
listed families.

These are possible consequences of the specific CVE, not presumed later stages of an attack.

### InformationDisclosure — Read protected information

Exploitation permits an unauthorized party to learn information beyond its intended
visibility. Select a specific information class only when that class is established; a
generic arbitrary-read statement need not establish which secrets exist in the readable
region.

- **PrivateDataDisclosure — Read private application data or communications.** Private business records, user content, account metadata, messages or traffic contents become readable beyond their intended visibility, regardless of whether stored or transmitted. Merely obtaining encrypted bytes is insufficient. Disclosure confined to authentication secrets or cryptographic secrets uses CredentialRecovery or CryptoSecretRecovery; system and runtime internals use SystemDataDisclosure.
- **SystemDataDisclosure — Read system or runtime internals.** Protected system files, raw process memory, runtime configuration, internal layout or comparable system/runtime information becomes readable. Filesystem storage alone does not make private application records or communications system internals; those use PrivateDataDisclosure. Disclosure confined to credentials or cryptographic keys uses CredentialRecovery or CryptoSecretRecovery.
- **CredentialRecovery — Recover authentication secrets.** Passwords, usable session tokens or other non-key authentication secrets become obtainable; successful impersonation remains a separate question.
- **CryptoSecretRecovery — Recover cryptographic secrets.** Private keys or other secret cryptographic material become obtainable; its subsequent use is not assumed.

### ProtectedStateChange — Change protected data or behavior

Exploitation permits unauthorized modification, creation, removal or substitution of
protected state or output. A write primitive with no established target can remain at this
family.

- **StoredStateModification — Alter protected stored data, files or configuration.** Exploitation permits unauthorized creation, modification, replacement or removal of stored business or user records, filesystem objects, service settings, identity or role policy, access rules or other operational/security configuration. Storage format does not create separate labels for the same change. A native-memory write primitive with no established stored target remains at ProtectedStateChange. Trusted-origin output substitution is TrustedOutputSubstitution and physical/control-state modification is PhysicalStateModification; select those additionally only when their distinct effects are established.
- **TrustedOutputSubstitution — Substitute trusted content or outputs.** Responses, documents, served artifacts or displayed results can be substituted with attacker-controlled content under a trusted producer or origin. Require that trusted presentation or publication effect; a stored-data/file change alone supports StoredStateModification. Both apply when storage modification and trusted-origin publication are separately established.
- **PhysicalStateModification — Alter physical or device-controlled state.** Protected actuator commands, physical-process setpoints or equivalent device outputs can be changed; ordinary digital records alone are insufficient.

### CodeExecution — Execute attacker-chosen behavior

Exploitation permits attacker-selected instructions, code, expressions or commands to run in
a protected execution context. Generic code execution without a known runtime stays at this
family.

- **NativeProcessExecution — Run native code in a user-space process.** Attacker-chosen native instructions or native control flow execute directly inside an affected user-mode process, such as through injected native payloads or code reuse. Merely launching an operating-system program or running an interpreted script does not separately establish this capability; those use OSCommandExecution or LanguageRuntimeExecution. Kernel, boot and firmware execution is PrivilegedMachineExecution.
- **OSCommandExecution — Run operating-system commands or programs.** Attacker-chosen operating-system commands or external program invocations execute under an affected execution identity. Require the command/process invocation, not merely generic code execution. A managed runtime invoking an OS program can support both OSCommandExecution and LanguageRuntimeExecution when both runtime execution and process invocation are established.
- **LanguageRuntimeExecution — Run code in a service-side language runtime.** Attacker-selected source, scripts, expressions or active object behavior execute inside a protected server/application language runtime. Browser-origin active content is BrowserOriginExecution; native process hijacking alone is NativeProcessExecution. Launching a pre-existing executable without evidence of attacker-selected language-runtime behavior establishes OSCommandExecution rather than this label.
- **BrowserOriginExecution — Run browser code under a protected origin.** Attacker-selected active content executes with the affected web origin's context; arbitrary machine-code execution is not implied.
- **PrivilegedMachineExecution — Run code in kernel, boot or firmware context.** Attacker-chosen code executes in a kernel, bootloader, hypervisor or device-firmware control context.

### AuthorityBoundaryBreach — Acquire authority or cross an isolation boundary

Exploitation permits an attacker to use another security principal's authority or access a
domain from which it should be isolated. Reading data alone does not establish identity
impersonation.

- **UserAccountImpersonation — Act as another non-administrative account.** The attacker can perform actions using another ordinary user's authenticated identity; object access alone is insufficient.
- **AdministrativeAuthority — Exercise administrative or system authority.** Administrative or root-equivalent actions become available on the affected application, instance or system. State the authority scope: application administration does not establish operating-system root, and root inside a container does not establish host authority or sandbox escape. Ordinary service-account execution alone is insufficient.
- **ExecutionSandboxEscape — Escape an execution sandbox.** A constrained process, application or container gains operations or resources beyond its intended execution boundary.
- **TenantNetworkBoundaryEscape — Cross a tenant or protected network domain.** An attacker gains access across an established tenancy or network segmentation boundary; a different host or object alone does not prove isolation crossing.
- **ServicePeerImpersonation — Impersonate a trusted service or device.** The attacker can act with the accepted identity of a service, machine or device peer; merely possessing a potentially useful secret is insufficient.

### ServiceDisruption — Disrupt service or operational availability

Exploitation prevents or degrades intended service or operational progress. A generic
supported denial-of-service statement can remain here when the disruption mode is not
established.

- **ProcessTermination — Terminate a process or service.** An affected process, service, worker or session can be crashed, forcibly exited or restarted.
- **ExecutionProgressBlock — Block progress without termination.** A hang, deadlock or blocked execution prevents an affected operation or service from progressing.
- **ServiceCapacityDepletion — Deplete capacity or degrade performance.** CPU, memory, storage, quotas, workers or similar capacity can be exhausted or tied up enough to degrade intended service.
- **NetworkCommunicationLoss — Interrupt network communication.** Intended connectivity, routing, message delivery or peer communication can be disrupted.
- **PhysicalFunctionDisruption — Interrupt physical or control functions.** An embedded or industrial device can be prevented from performing its protected physical/control role; harm or injury is not automatically inferred.

## Boundaries that make this more than a CWE translation

Some familiar weakness names remain recognizable. Novelty is in the grouping and evidence
boundaries, not in making ordinary security vocabulary obscure. Several leaves deliberately
combine familiar variants; others distinguish the stage, trust context or capability established.

| Distinction | Why it matters for explanation and remediation |
| --- | --- |
| Query variants share QueryStructureInjection | The common failure is input supplying query structure; separate CWE-like leaves per query technology are unnecessary here. |
| Native bounds read/write share NativeBoundsViolation | One repair problem can produce different capabilities, which are represented independently under AttackerCapability. |
| Ordinary login vs recovery vs valid proof in the wrong context | IdentityProofBypass, RecoveryProofBypass and ProofContextMismatch distinguish repairs to proof verification, account lifecycle and proof binding. |
| Recycled handle vs dead native object | RecycledHandleBinding concerns identity of a resource; NativeLifetimeViolation concerns memory lifetime. A reused descriptor need not involve invalid memory. |
| Path normalization vs protocol interpretation disagreement | ResourcePathEscape and RequestInterpretationFailure require the specific validated/consumed representation boundary, rather than a generic input-validation label. |
| Object restoration vs accepted executable file vs installed artifact | UnsafeObjectRestoration, ExecutableContentIntake and UntrustedArtifactAdmission locate trust at reconstruction, content processing and installation. Code execution alone cannot choose among them. |
| Proof invalidation vs stale permission decision | InvalidatedSessionReuse requires continued acceptance of invalidated authentication state; StateConsistencyFailure requires reuse of a decision after its supporting state changed. |
| Cryptographic verification vs artifact admission | CryptoVerificationFailure identifies an omitted cryptographic check; UntrustedArtifactAdmission identifies the installation boundary. Select both only when both are established. |
| Information recovery vs identity use | CredentialRecovery/CryptoSecretRecovery and AuthorityBoundaryBreach require different supported capabilities; obtaining a secret does not automatically prove a login or service impersonation path. |
| Runtime execution vs privileged authority | CodeExecution records where/what runs; AuthorityBoundaryBreach records authority or isolation crossed. Execution in an ordinary service process is not administrator control. |

Families intentionally permit multiple independent mechanisms. A genuinely established chain can
receive more than one leaf, but a hypothetical chain cannot be manufactured to populate the taxonomy.

## Illustrative classifications

These are invented evidence summaries to explain the proposed definitions, not CVE benchmark cases.
They do not establish performance or real-world label coverage.

| Supplied facts | Supported labels | Unsupported extra inference |
| --- | --- | --- |
| A request parameter is concatenated into shell syntax; a separator runs a command as a restricted service user. | ShellSyntaxInjection, OSCommandExecution | Administrator authority, sandbox escape, a native-memory cause. |
| A valid token for application A is accepted by application B without checking its audience; it permits actions as a particular ordinary user. | ProofContextMismatch, UserAccountImpersonation | A weak signing algorithm or exposed signing key. |
| An XML document's external reference reads a protected server configuration file; the source identifies no credentials. | EmbeddedReferenceEscape, SystemDataDisclosure | Server-side outbound requests, credential recovery, code execution. |
| A repeated numeric handle now refers to another user's resource, and the attacker reads that user's application record. | RecycledHandleBinding, PrivateDataDisclosure | Native use-after-free, account impersonation. |
| Two concurrent redemption requests both succeed despite a one-use rule, changing the user's stored balance twice. | StateConsistencyFailure, StoredStateModification | Query injection, native arithmetic overflow. |
| A document triggers out-of-bounds native access and crashes a worker; the source establishes neither read nor write direction. | NativeBoundsViolation, ProcessTermination | Arbitrary memory disclosure or code execution. |
| A firmware updater accepts an unsigned image, and the supplied facts establish that attacker code can run as firmware after update. | UntrustedArtifactAdmission, PrivilegedMachineExecution | Recovery of a signing key or a cryptographic algorithm failure. |
| An advisory establishes remote code execution but provides no mechanism or execution runtime. | CodeExecution | Any mechanism leaf, privileged authority or a particular runtime. |

## Compatibility and evaluation limits

The current pipeline is a fixed constraint. The reviewed investigation context is taxonomy-free;
classification receives supported findings, selected exact passages, CWE association context and
the target taxonomy. Classification itself cannot fetch a source to resolve a new distinction.
Consequently, definitions should primarily require properties likely to survive an ordinary
mechanism-focused investigation. Source code reconstruction, exact exploit offsets or proof of
every subsequent attack step are not prerequisites for these labels.

The existing single-parent JSON format, independent roots, multi-label output and `most_specific`
normalization can represent this design. No facet constraint is assumed: the application will not
force one VulnerabilityMechanism and one AttackerCapability label. Some CVEs will support multiple labels; some will support only a parent
or only an impact. Optional CTF tags and remediation notes do not need runtime features.

Independently authoring the taxonomy reduces direct CWE-to-target lookup opportunities. It cannot
remove CWE-derived hints from this intentionally unchanged pipeline or establish that a model has
not memorized public CVEs. The defensible claim is testing transfer to a supplied custom hierarchy
under realistic research access, not a contamination-free test of unseen vulnerability knowledge.
Changing names or hiding an obvious CWE mapping behind opaque IDs would not solve that problem.

For a later benchmark, freeze the definitions before selecting held-out cases. Select from primary
advisories/technical reports independently of CVEAgent output; do not generate expected labels by
mapping NVD CWE assignments or projecting the old 50-case answers. Include sibling contrast cases,
multi-mechanism cases, generic-parent cases and impact-only cases. Include newer and less prominent
CVEs where practicable, while recognizing that public research access still exposes descriptions.

Report existing micro/macro F1 and mismatches. In the accompanying analysis, also separate VulnerabilityMechanism/AttackerCapability
errors and distinguish missing investigation evidence from misclassification of available evidence.
These are recommendations for later review, not implemented metrics or code changes. A small
benchmark cannot establish coverage of all 92 nodes. Fifty cases are fewer than one case per node on average; average counts are not coverage,
and larger support is needed for per-label conclusions.

The existing classification prompt emphasizes mechanism-based explanation and confidence even
when only consequences are known. Its independent-label rules allow impact labels, but a later
pilot should check impact-only behavior under the unchanged prompt rather than assume it works
equally well for both branches. No live evaluation has been performed for this proposal.

## Current artifacts and review limits

The executable taxonomy and independently researched 50-case benchmark now accompany this design.
The ambiguity revision merges redundant descriptions and clarifies boundaries; it does not add
vulnerability facts or tune definitions to obtain better agent scores. No runtime code changed.
The fixture README records the merge mapping and family-by-family review. A live agent evaluation
and broader coverage remain separate work.
