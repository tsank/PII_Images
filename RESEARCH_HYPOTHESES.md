# Research Hypotheses for PrivacyProof AI

This document states the research questions and experimental design for the Cost-Aware Privacy Closure architecture. These are hypotheses to be tested against the benchmark, not claims of proven performance.

## 1. Directional IP / invention-disclosure concepts

The following concepts remain directional and are preserved as research/invention-disclosure material only:

- cost-sensitive PII decisioning
- task utility constraints
- heterogeneous blind verification
- coverage verification
- adversarial identity recovery
- iterative Privacy Closure
- evidence-bearing PrivacyProof certification

These are not asserted as proven or patentable claims in this document.

## 2. Benchmark comparison structure

The primary benchmark comparison should include four approaches:

1. maximum/aggressive redaction
2. single-pass intelligent redaction
3. redaction + verification
4. Cost-Aware Privacy Closure

This sequence allows comparison between decreasing privacy risk and declining utility.

The primary evaluation should analyze both:

- residual privacy risk
- task utility

and support privacy–utility Pareto-frontier analysis.

## 3. Hypothesis H1: Cost-aware sanitization improves the privacy–utility tradeoff

Research question:
- Does cost-aware sanitization achieve lower residual privacy risk at equal or better utility than a uniform aggressive-redaction baseline?

Proposed baseline:
- maximum/aggressive redaction

Experimental treatment:
- apply cost-sensitive policy decisions using calibrated probability and asymmetric cost values

Independent variables:
- PII category cost model
- utility weight model
- severity weighting
- protection threshold

Dependent metrics:
- residual privacy risk
- task utility score
- over-redaction rate
- false-positive rate
- severity-weighted residual risk

Success criterion:
- privacy-risk non-inferiority within a predefined benchmark tolerance together with materially higher task utility, or
- superior privacy–utility Pareto performance relative to the aggressive baseline

Tolerance values remain policy-configurable and are intentionally not fixed in this document.

Potential confounders:
- benchmark imbalance between high-risk and low-risk categories
- over-penalizing generic image utility metrics rather than task-needed fields
- poor calibration of PII probability estimates

## 4. Hypothesis H2: Heterogeneous blind verification identifies residual leakage missed by conventional or single verification

Research question:
- Does blind verification discover residual privacy leakage that is missed when the verifier is informed by the redactor’s own findings or a single detector family?

Proposed baseline:
- redaction + single verification path

Experimental treatment:
- run blind verification with heterogeneous detector families and independent evidence paths

Independent variables:
- verifier family
- modality diversity
- algorithm diversity
- evidence path diversity

Dependent metrics:
- residual PII count
- residual PII rate
- metadata leakage count
- encoded leakage count
- verifier agreement
- detection recall for residual findings

Success criterion:
- blind verification increases detection of residual leakage relative to homogeneous or informed verification without inflating false positives beyond policy tolerance

Potential confounders:
- correlated verifier blind spots
- same OCR stack used with different wrappers
- benchmark artifacts containing only a narrow set of PII classes

## 5. Hypothesis H3: Attack-oriented verification identifies identity leakage missed by passive rescanning

Research question:
- Can adversarial privacy testing recover identity, direct identifiers, or contextual combinations that passive re-scanning misses?

Proposed baseline:
- redaction + passive re-scan

Experimental treatment:
- simulate adversarial recovery attempts such as OCR recovery, magnification, background recovery, metadata extraction, and partial reconstruction

Independent variables:
- attack family
- severity of attack mode
- artifact type and context
- residual content layout

Dependent metrics:
- adversarial attack success rate
- recovered direct identifiers count
- recovered contextual linkage success
- residual privacy risk after attack

Success criterion:
- attack-oriented verification reveals real residual leakage that passive rescanning misses, and the corrective loop reduces the risk without unacceptable utility loss

Potential confounders:
- benchmark generation too clean or too synthetic
- adversarial attack families not representative of real-world conditions
- overly aggressive sanitization removes all attack surfaces, reducing discriminative power

## 6. Hypothesis H4: Iterative Privacy Closure reduces residual risk versus one-pass sanitization while maintaining a utility floor

Research question:
- Does iterative Privacy Closure materially reduce residual privacy risk compared with one-pass sanitization while preserving a minimum utility floor?

Proposed baseline:
- single-pass intelligent redaction

Experimental treatment:
- run repeated cycles of verification, critique, corrective redaction, and re-verification up to a configurable maximum loop count

Independent variables:
- loop count
- maximum remediation loops
- severity thresholds
- utility floor

Dependent metrics:
- residual risk over iterations
- utility retention over iterations
- number of corrective iterations
- latency by stage
- closure score

Success criterion:
- iterative closure improves residual privacy risk and achieves closure without catastrophic utility degradation or unbounded loops

Potential confounders:
- loop oscillation between protection and utility tradeoffs
- minor changes in image layout, metadata, or attack family causing non-convergence
- threshold tuning and review band miscalibration

## 7. Hypothesis H5: Verifier diversity may be more predictive of residual leakage than verifier count or agreement alone

Research question:
- Does the diversity of verification methods predict residual privacy risk better than raw verifier count or agreement among correlated checks?

Proposed baseline:
- homogeneous verification or simple verifier agreement metrics

Experimental treatment:
- compare sets of verifiers with different modal and algorithmic diversity

Independent variables:
- modality diversity
- algorithm-family diversity
- provider/model diversity
- evidence-path diversity
- empirical error correlation

Dependent metrics:
- residual privacy risk
- residual leakage by class
- blind verification recall
- coverage verification recall
- computed verifier diversity score

Success criterion:
- more diverse verifier sets reduce residual leakage and better explain failure modes than verifier count alone

Potential confounders:
- weak diversity definition
- correlated blind spots across very different methods
- benchmark not rich enough to separate diversity effects from simple coverage effects

## 8. Hypothesis H6: PrivacyProof improves auditability and reproducibility of release decisions

Research question:
- Does a structured PrivacyProof artifact improve auditability and consistency of release decisions relative to an opaque “PII removed” status?

Proposed baseline:
- release decision without artifact evidence

Experimental treatment:
- produce PrivacyProof certificates with traceable evidence and compare human review or policy review outcomes

Independent variables:
- evidence completeness
- certificate structure
- benchmark/profile used
- review team

Dependent metrics:
- release decision reproducibility
- time to audit review
- review disagreement rate
- completeness of evidence package
- closure status traceability

Success criterion:
- review teams can reproduce the release decision consistently from the certificate and policy evidence without relying on unstructured narrative explanations

Potential confounders:
- certificate is too verbose or too minimal
- evidence package cannot be reconstructed without additional system context
- different reviewers interpret thresholds differently

## 9. Experimental design and evaluation criteria

The benchmark should evaluate each treatment against the same synthetic image set and the same task profile.

For each configuration, measure:

- residual privacy risk
- task utility
- false-negative rate
- false-positive rate
- residual PII count and rate
- severity-weighted residual risk
- adversarial attack success rate
- latency per stage
- correction iterations
- closure status achieved or blocked

For Pareto analysis:

- plot residual privacy risk against task utility for each treatment
- identify the frontier showing the privacy–utility tradeoff
- compare the Cost-Aware Privacy Closure treatment against aggressive and non-iterative baselines

## 10. Benchmark configuration assumptions

The benchmark is intentionally constrained to support a clean evaluation of the architecture:

- synthetic data only
- one ImageAsset processed at a time
- hard-zero classes fixed by policy for V1
- task utility defined by required task fields rather than generic image similarity
- fail-closed release policy
- remediation loops capped at 3 by default with policy configurability
- no generative inpainting in V1
- no real PII in the benchmark

## 11. Research caution

The following should be preserved as design boundaries rather than asserted outcomes:

- these hypotheses are testing directions, not confirmed results
- no claim is made that arbitrary real-world images can be guaranteed mathematically free of all PII
- the benchmark claim is limited to the defined synthetic specification and policy profile
- the PrivacyProof certificate captures evidence, not absolute proof

## 12. Summary

The research value of the architecture is not just in a stronger default redaction pass. It is in the combination of:

- cost-aware decisions
- task utility constraints
- independent blind verification
- coverage verification
- adversarial identity recovery attempts
- iterative closure
- evidence-bearing certification

The benchmark is designed to test whether this combined architecture produces a better privacy–utility operating point than simpler, more aggressive, or one-pass approaches.
