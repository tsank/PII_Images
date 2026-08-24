# PrivacyProof AI / Cost-Aware Privacy Closure

## 1. Enterprise problem

PrivacyProof AI addresses a constrained but operationally important problem: synthetic images may contain direct, contextual, encoded, or hidden identifiers that must be removed before the image can be released downstream. The system is not a generic image redaction engine. It is a privacy-aware release system whose objective is to reduce residual privacy risk while preserving the business/task value of the image.

This is not framed as “remove all possible information.” That would suppress business utility and may still leave hidden leakage if not checked carefully. Instead, the system treats PII handling as a cost-sensitive decision problem with asymmetric penalties:

- false negatives create privacy leakage risk
- false positives destroy useful information
- the release decision must be based on evidence, policy, and a closed-loop verification process

## 2. Architectural thesis

The core architectural principle is:

Privacy is not maximum redaction.

The system aims to **minimize expected loss:**

***ExpectedLoss(action) = PrivacyLoss + UtilityLoss***

For each candidate region or information item, the system estimates:

**P(PII | evidence)**

and balances:

- false-negative cost (privacy leakage)
- false-positive cost (utility destruction)
- severity and context
- downstream task utility
- benchmark constraints

The system is a Cost-Aware Privacy Closure architecture:

- discovery identifies candidate sensitive content
- decision logic chooses PRESERVE, PROTECT, or REVIEW
- sanitization transforms the artifact
- independent verification checks that the result is actually safe
- adversarial testing attempts to recover or infer protected identity
- iterative correction continues until closure criteria are satisfied or the system fails closed

## 3. Privacy vs utility problem

The central failure mode of naive systems is one of two extremes:

1. Over-redaction
   - removes all useful information
   - destroys downstream task value
   - produces a visually “safe” image but unusable business artifact

2. Under-redaction
   - leaves residual PII, hidden metadata, encoded identifiers, or contextual leakage
   - creates privacy exposure
   - may pass a shallow check but fail a real privacy audit

The architecture therefore treats privacy as an optimization constrained by utility.

The objective is not to maximize removal. It is to minimize total expected loss while satisfying strong privacy constraints.

## 4. False-positive / false-negative cost model

Decision theory is the foundation for classification and action selection.

For each candidate item i:

- $p_i$ = P(PII | $evidence_i$)
- $C_{FN,i}$ = false-negative cost (privacy leakage cost)
- $C_{FP,i}$ = false-positive cost (utility destruction cost)

Conceptually:

ExpectedLoss(PRESERVE, i) = p_i * C_FN,i
ExpectedLoss(PROTECT, i) = (1 - p_i) * C_FP,i

A conceptual threshold is:

T = C_FP / (C_FP + C_FN)

This threshold is policy-driven and not treated as a magic constant in the graph logic.

This architecture separates:

- raw detector confidence
- calibrated PII probability
- severity
- privacy cost
- utility cost
- policy threshold
- expected-loss value
- decision margin

The core policy node calculates the action, while the redaction-planning node converts PROTECT decisions into concrete sanitization actions.

## 5. Responsibility boundary

The graph must preserve this strict boundary:

- `policy_decision` decides only:
  - PRESERVE
  - PROTECT
  - REVIEW
- `build_redaction_plan` does not repeat the classification decision; it converts PROTECT decisions into concrete sanitization actions

This prevents the same logic from being reused in two contradictory ways.

## 6. Core design principle: closure not just redaction

Closure is achieved only when the artifact meets benchmark- and policy-scoped privacy requirements under independent verification and adversarial testing.

The architecture explicitly distinguishes:

- one-pass sanitization
- successful verification
- legal/operational release readiness
- benchmark-scoped closure
- universal guarantee claims, which are explicitly rejected

The benchmark claim is scoped to the defined test specification, not to arbitrary real-world images.

## 7. Full LangGraph topology

```mermaid
flowchart TD
    A[ingest_image] --> B[initialize_context]
    B --> C[detect_pii_multimodal]
    B --> D[detect_pii_deterministic]
    C --> E[fuse_evidence]
    D --> E
    E --> F[contextual_reasoning]
    F --> G[policy_decision]

    G -->|PROTECT| H[build_redaction_plan]
    G -->|PRESERVE| J[blind_privacy_verification]
    G -->|REVIEW| R1[review_escalation]

    H --> I[sanitize_artifact]
    I --> J

    R1 --> G

    J --> K[coverage_verification]
    K --> L[utility_verification]
    L --> M[critic_review]

    M --> N{Residual or over-redaction risk?}
    N -- Yes --> O[adversarial_privacy_attack]
    O --> P{Attack success or residual risk?}
    P -- Yes --> Q[corrective_policy_decision]
    P -- No --> T[evaluate_closure]
    N -- No --> T

    Q --> H2[build_corrective_redaction_plan]
    H2 --> R[corrective_redaction]
    R --> S[reverify_privacy]
    S --> T

    T --> U{Closure achieved?}
    U -- No --> V{Loop count < max?}
    V -- Yes --> Q
    V -- No --> Z[BLOCK]
    U -- Yes --> W[release_gate]
    W --> Y{Release policy satisfied?}
    Y -- Yes --> X[emit_privacy_certificate]
    Y -- No --> Z
```

## 8. Node responsibilities

### ingest_image
Loads the image and associated metadata, establishing the original artifact and provenance.

Deterministic.

### initialize_context
Loads the benchmark or production policy, task profile, utility requirements, and closure thresholds.

Deterministic.

### detect_pii_multimodal
AI/VLM-based discovery of likely PII, contextual leakage, and hidden identity clues.

AI/VLM-assisted.

### detect_pii_deterministic
Deterministic detection sources such as OCR, regex, QR/barcode decoding, metadata inspection, face detection, and direct-identifier logic.

Deterministic.

### fuse_evidence
Normalizes the evidence from all sources, deduplicates overlaps, and aggregates uncertain or correlated findings.

Deterministic.

### contextual_reasoning
Estimates contextual risk, quasi-identifier leakage, and business-sensitive combinations such as role + department + city.

AI/VLM-assisted with structured results.

### policy_decision
Evaluates each finding using:

- calibrated probability
- privacy severity
- utility cost
- policy threshold
- expected loss

It yields one of:

- PRESERVE
- PROTECT
- REVIEW

Deterministic policy logic.

### build_redaction_plan
Takes PROTECT entries and converts them into concrete sanitization actions.

This stage must not reclassify the candidate; it only materializes a protection action.

Deterministic.

### sanitize_artifact
Creates a new artifact version from the current image and applies the redaction plan.

Deterministic.

### review_escalation
A bounded REVIEW path that routes uncertain findings to a second verification family, contextual reasoning, or a stricter policy profile. It is not a terminal failure state.

Deterministic policy routing with structured escalation output.

### blind_privacy_verification
Independently inspects the current sanitized artifact version, the current sanitized metadata snapshot, and the applicable verification scope.

It must not initially receive:

- original image content
- raw detector findings
- fused findings
- redaction decisions
- redaction actions
- original sensitive regions

It reads only:

- current sanitized ArtifactVersion
- current metadata snapshot
- applicable PrivacyPolicy verification scope

Question:

> What sensitive information can I independently discover in this sanitized artifact?

This must be a blind validation pass designed to reduce confirmation bias.

Deterministic and/or AI-assisted depending on the verifier family.

### coverage_verification
Compares the original finding set against the final artifact state and redaction outcomes.

Question:

> Did every originally identified sensitive element reach a valid terminal state?

Deterministic.

### utility_verification
Measures task-required field retention rather than generic image similarity.

For Benchmark V1, this is deterministic and task-field based.

Deterministic by default; future AI-assisted semantic checks may be added without changing the graph contract.

### critic_review
Performs bidirectional critique:

- under-redaction critique
- over-redaction critique

Structured object output only.

AI/VLM-assisted with strict schema.

### adversarial_privacy_attack
Attempts to recover identity or PII from the sanitized artifact by attacking the output itself.

Examples include OCR recovery, magnification, QR/barcode decode, metadata extraction, reflective leakage, and quasi-identifier linkage.

Deterministic and/or AI-assisted.

### corrective_policy_decision
When an adversarial or residual finding occurs, the system re-evaluates whether additional protection is worth the additional utility loss before deciding on a new sanitization action.

This is explicitly not “redact more by default.”

The decision boundary remains the same as the main policy decision: choose PRESERVE, PROTECT, or REVIEW, based on updated evidence and expected loss.

Deterministic policy logic.

### build_corrective_redaction_plan
Converts the corrective PROTECT decision into concrete sanitization actions.

It does not decide whether the information should be protected; it translates the decision into action objects for execution.

Deterministic.

### corrective_redaction
Executes the corrective sanitization actions produced by the corrective planning step.

This stage performs actions, it does not decide whether protection is needed.

Deterministic.

### reverify_privacy
Runs another privacy verification cycle after corrective sanitization.

Deterministic + independent verification.

### evaluate_closure
Computes closure status and the closure history across iterations.

If closure remains incomplete and the loop limit has not been met, it routes to `corrective_policy_decision` rather than reusing stale primary decisions.

Deterministic.

### release_gate
Applies fail-closed policy logic:

- no closure -> block release
- closure achieved -> permit release
- policy mismatch -> block or escalate to human review hook

Deterministic.

### emit_privacy_certificate
Creates a signed/evidence-bearing PrivacyProof summary.

Deterministic assembly of evidence and metrics.

## 9. Deterministic vs AI/VLM boundaries

Deterministic components are used for:

- metadata inspection
- OCR and pattern matching
- QR/barcode decoding
- face detection
- hash and artifact lineage
- policy thresholds
- closure computation
- real release gate logic
- metric computation

AI/VLM components are used for:

- multimodal discovery
- contextual PII reasoning
- under-redaction critique
- over-redaction critique
- utility judgment support
- adversarial scenario generation

The graph should allow future AI-assisted semantic utility verification without changing the core topology.

## 10. PRESERVE / PROTECT / REVIEW routing

The routing logic is as follows:

### PRESERVE
The candidate is retained under current policy because the expected privacy loss is below the protection threshold and utility is sufficiently valuable.

Important: PRESERVE does not bypass final privacy verification.

### PROTECT
The item satisfies a privacy-risk trigger and is slated for sanitization.

The action is pushed to `build_redaction_plan` and then `sanitize_artifact`.

### REVIEW
The item lives in an uncertainty band. It is escalated to:

- another verifier family
- contextual reasoning
- stricter policy profile
- human-review hook where allowed by policy

REVIEW is a genuine abstention state, not a hidden failure path.

## 11. Blind verification

Blind verification is a first-class independent pass.

Requirements:

- no initial access to original detector findings
- no initial access to redactor assumptions
- no initial access to the redaction decisions
- receives only the sanitized artifact, sanitized metadata, and benchmark/production policy

It answers:

> What sensitive information can I independently discover in this sanitized artifact?

This reduces confirmation bias and prevents the redactor from validating itself.

## 12. Coverage verification

Coverage verification answers a different question:

> Did the original sensitive elements make it to a valid terminal state after sanitization?

It compares:

- original findings
- sanitization actions
- final artifact state
- metadata state
- closure status

This stage validates the coverage of the sanitization plan, not the independent detectability of residual content alone.

## 13. Bidirectional critic

The critic performs dual critique:

### Under-redaction critique
Questions it tries to answer:

- What PII may still remain?
- What metadata or hidden channel could still leak identity?
- Are there indirect or contextual reprisal risks?
- Is there a likely correlated-detector blind spot?

### Over-redaction critique
Questions it tries to answer:

- What non-sensitive information was unnecessarily removed?
- Which task-required fields were damaged?
- Did the redaction materially lower business utility?
- Could a less destructive action satisfy the privacy requirement?

The critic must return structured findings, not a free-form essay.

## 14. Adversarial verification

The attack layer does not merely re-scan for obvious leaks. It attempts active recovery or inference.

Potential families:

- OCR recovery
- magnification/tiny-text recovery
- QR/barcode decoding
- metadata extraction
- face/re-identification probe
- reflection/background recovery
- quasi-identifier linkage
- partial identifier reconstruction where appropriate

Important distinction:

- production-style attacker: operates on sanitized artifact under realistic conditions
- benchmark/evaluation attacker: may use controlled benchmark assumptions, but this should not silently leak benchmark knowledge into production logic

Adversarial findings feed a corrective policy decision, not immediate blanket redaction.

## 15. Corrective remediation path

The design explicitly includes:

Attack Finding -> Corrective Policy Decision -> Corrective Sanitization

This is important because an attack signal does not automatically mean “remove more.” It means:

- estimate whether additional sanitization is worth the additional utility loss
- choose whether to protect more, preserve more, or escalate to REVIEW
- re-run privacy verification after the corrective action

This preserves the cost-aware objective and avoids a degenerate “blindly over-redact until no attack works” behavior.

## 16. Privacy Closure state machine

State definitions:

- NOT_EVALUATED
- REMEDIATION_REQUIRED
- ACHIEVED
- BLOCKED

Transition logic:

- initialization: NOT_EVALUATED
- after evidence gathering and first verification: REMEDIATION_REQUIRED if privacy or utility issues remain
- after all closure conditions pass: ACHIEVED
- if loop limit exceeded, or policy conditions remain unsatisfied: BLOCKED

The system records closure_history across iterations:

R0 -> R1 -> R2 -> ...

Each closure evaluation captures:

- residual privacy risk
- utility score
- action list and iteration count
- findings from blind verification, coverage verification, and adversarial testing

## 17. Fail-closed release gate

Final release is deterministic and does not depend on an LLM or a free-form “looks good” decision.

Release is granted only if:

- all closure conditions are satisfied
- no actionable direct residual PII remains
- encoded leakage is absent
- metadata leakage is absent
- severity-weighted residual risk is within policy
- adversarial attack success is below policy threshold
- utility is above required threshold
- loop count has not exceeded policy maximum

Otherwise:

- reprocess if allowed
- human review hook if enabled by policy
- else BLOCK

## 18. Immutable artifact lineage

Artifacts must never be overwritten in place.

Preserve lineage such as:

- I0 = original artifact
- I1 = sanitized iteration 1
- I2 = corrected iteration 2
- I3 = final accepted artifact

For each artifact version, store:

- hash
- parent lineage link
- stage created in the graph
- metadata snapshot
- redaction plan reference
- verification reference
- timestamp

This supports auditability and PrivacyProof evidence generation.

## 19. PrivacyProof certificate

PrivacyProof is a structured evidence-bearing certificate, not an absolute guarantee.

It contains:

- final artifact hash
- original artifact provenance reference where policy allows
- policy version
- benchmark or production profile
- PII classes tested
- discovery methods
- blind verification methods
- coverage verification methods
- adversarial methods
- model/detector versions
- thresholds and policy profile
- remediation iterations
- privacy metrics
- utility metrics
- closure status
- release decision
- evidence package reference
- artifact lineage reference

## 20. Benchmark vs production separation

The core workflow is generic, but benchmark and production concerns are separated by policy and evaluation configuration.

This avoids logic like:

if benchmark == demo_001

The architecture instead uses:

- generic privacy workflow
- privacy policy schema
- benchmark policy profile
- production policy profile
- benchmark metrics
- production release policy

This ensures benchmark logic informs evaluation without being embedded in the operational graph.

## 21. V1 assumptions

The following are frozen for Benchmark V1:

- dataset: 100% synthetic
- processing unit: one ImageAsset
- financial identifiers: hard-zero
- government-like identifiers: hard-zero
- employee IDs: hard-zero
- phone numbers: hard-zero
- emails: hard-zero
- signatures: hard-zero
- QR/barcode payloads containing direct PII: hard-zero
- sensitive metadata: hard-zero
- names: hard-zero
- faces: hard-zero
- role, city and department individually: contextual
- quasi-identifier combinations: policy and risk-based
- primary utility metric: task-required field retention
- release policy: fail closed
- initial maximum remediation loops: 3, configurable by policy
- latency: instrument by stage; no fixed SLA yet
- no real PII in development benchmark
- no generative inpainting in V1
- human review integration: architectural hook only
- verifier diversity score: future research metric, not a V1 release constraint

## 22. Final summary

This architecture is designed to avoid three common traps:

1. maximum redaction that destroys utility
2. single-verifier false confidence
3. release decisions based on unstructured or non-auditable outputs

Instead, it uses:

- cost-aware detection and action selection
- independent blind verification
- coverage verification
- utility-aware decisioning
- adversarial recovery testing
- iterative closure
- deterministic fail-closed release gates
- evidence-bearing PrivacyProof certification

This is the final frozen conceptual architecture for the project.
