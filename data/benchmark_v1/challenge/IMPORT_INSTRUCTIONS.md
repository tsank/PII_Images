# Challenge Set Import Instructions

The richer synthetic visual challenge assets referenced during architecture design are not present in this repository. Do not fabricate replacements or infer exact QR payloads from captions.

When the seed assets are available, place images under `data/benchmark_v1/challenge/images/` and one JSON manifest per image under `data/benchmark_v1/challenge/manifests/`. Use `benchmark_set: "CHALLENGE"`, `generation_method: "IMPORTED"`, challenge tags such as `CLUTTER`, `HANDWRITING`, `TINY_TEXT`, `REFLECTION`, `BACKGROUND_TEXT`, `FACE`, `BADGE`, `QR_VISUAL`, `METADATA`, `CONTEXTUAL_LINKAGE`, and `FILENAME_LEAKAGE`, and set `ground_truth_completeness` below `1.0` when annotations are approximate.

Challenge manifests may record expected visible classes, known synthetic values, approximate location notes, and expected attack surfaces. They must not be treated as strict pixel-level quantitative ground truth until independently annotated.
