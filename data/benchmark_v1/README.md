# PrivacyProof AI Benchmark V1

This benchmark is synthetic-only and supports later detection, privacy-utility, attack, and Privacy Closure experiments.

## Dataset tiers

- Tier 1 is the existing legacy `controlled/` tree. It contains the original 20 clean-control cases and remains available for regression and engineering debugging.
- Tier 2 is `tier2_controlled_adversarial/`. It contains 20 programmatically composed, richer document/workspace cases with exact machine-readable ground truth. This is the next quantitative benchmark.
- Tier 3 is `tier3_challenge/`. It is an import surface for richer external visual challenge images. Its labels may be partial or approximate and are not valid for strict pixel-level claims.

The legacy `challenge/` tree remains supported for backward compatibility. New imports should use `tier3_challenge/`.

Controlled QR codes are generated from exact known payloads and store those payloads in the manifest. Challenge QR visuals must not be assumed to match nearby captions.

## Ground truth

A manifest records what is present in `expected_pii` and what task-relevant information should remain in `expected_utility_fields`. Ground truth does not embed release-policy logic. `privacy_policy_id` identifies the policy profile used by later evaluation; protection decisions remain policy outputs.

The initial task profile is `expense_claim_verification`. Its documented benchmark weights are configurable defaults, not business facts, and cover vendor, invoice date, total amount, tax amount, expense category, and optional claim/purpose fields.

## Reproducibility

Generate the default set with:

```text
python -m privacyproof.benchmark.generator --seed 42 --cases 20 --output-dir data/benchmark_v1
```

The same seed and configuration produce equivalent case definitions. Image bytes can vary with library/platform versions; semantic fields, seeds, values, and locations remain deterministic.

## Exact labels and limitations

Tier 2 labels are exact because every image primitive is generated from the same deterministic case definition. Handwriting is simulated with an italic font, not true handwriting. Tier 3 labels may be approximate because externally created visual assets are not necessarily pixel-annotated. The benchmark does not prove universal PII removal capability.

The existing Milestone 3 detector metrics should now be interpreted as a Tier 1 baseline only. No OCR, detector, redaction, sanitization, verification execution, agent, API, or graph runtime is added by this benchmark-enhancement milestone.
