# Tier 3 Challenge Set Import Instructions

The richer synthetic/adversarial visual assets created outside this repository are not currently available here. Do not fabricate replacements or infer exact QR payloads from visible captions.

Place imported images in `data/benchmark_v1/tier3_challenge/images/` and one JSON manifest per image in `data/benchmark_v1/tier3_challenge/manifests/`. Use:

- `tier`: `TIER3_CHALLENGE`
- `benchmark_set`: `CHALLENGE`
- `generation_method`: `IMPORTED`
- `ground_truth_completeness`: a value below `1.0` when labels are partial or approximate
- non-empty `challenge_tags`, such as `FACE`, `BADGE`, `QR_VISUAL`, `HANDWRITING`, `CLUTTER`, `REFLECTION`, `BACKGROUND_TEXT`, `TINY_TEXT`, `METADATA`, `CONTEXTUAL_LINKAGE`, or `FILENAME_LEAKAGE`
- `expected_attack_surfaces` and provenance details in `notes` or `annotation_notes`

Tier 3 is for qualitative and later adversarial evaluation. It must not be mixed with exact Tier 2 quantitative claims until independently annotated.
