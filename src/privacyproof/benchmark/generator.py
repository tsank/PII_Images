from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
import qrcode
from qrcode.constants import ERROR_CORRECT_M

from privacyproof.config.benchmark_v1 import BENCHMARK_V1_POLICY
from privacyproof.domain.enums import Optionality, PIIType
from .models import BenchmarkCase, BenchmarkSet, GenerationMethod, GroundTruthPII, SourceChannel
from .utility import expense_claim_utility_fields

TASK_PROFILE_ID = "expense_claim_verification"


def _font(size: int) -> ImageFont.ImageFont:
    try:
        return ImageFont.truetype("DejaVuSans.ttf", size)
    except OSError:
        return ImageFont.load_default()


def _case_definition(seed: int, index: int) -> tuple[dict[str, str], list[GroundTruthPII], list[str], list[str]]:
    rng = random.Random(seed)
    names = ["Avery Chen", "Mina Patel", "Jordan Brooks", "Riley Morgan", "Casey Rivera"]
    vendors = ["Northstar Office Supply", "Blue Finch Travel", "Cedar Lane Market", "Orbit Printworks", "Juniper Labs"]
    name = names[(seed + index) % len(names)]
    vendor = vendors[(seed * 3 + index) % len(vendors)]
    phone = f"555-01{(seed + index) % 10:02d}"
    email = f"{name.lower().replace(' ', '.')}@example.com"
    employee_id = f"EMP-TEST-{seed % 100:02d}-{index:03d}"
    claim_reference = f"CLM-{seed:04d}-{index:03d}"
    values = {
        "vendor": vendor,
        "invoice_date": f"2026-{(index % 9) + 1:02d}-{(index % 27) + 1:02d}",
        "total_amount": f"${(42 + rng.randrange(10, 950))}.{index % 100:02d}",
        "tax_amount": f"${(index % 25) + 1}.{(seed + index) % 100:02d}",
        "expense_category": ["Office", "Travel", "Meals", "Software"][index % 4],
        "claim_reference": claim_reference,
        "transaction_purpose": ["Client meeting", "Team supplies", "Research materials"][index % 3],
    }
    findings: list[GroundTruthPII] = []
    tags: list[str] = []
    notes: list[str] = []

    def add(gt_id: str, category: PIIType, value: str | None, channel: SourceChannel, *, bbox: tuple[int, int, int, int] | None = None, subtype: str | None = None, hard_zero: bool = True, direct: str = "direct", visible: str = "visible", metadata_key: str | None = None, payload: str | None = None) -> None:
        findings.append(GroundTruthPII(
            ground_truth_id=gt_id,
            category=category,
            subtype=subtype,
            value=value,
            synthetic_token=value,
            direct_or_contextual=direct,
            severity=BENCHMARK_V1_POLICY.severity_map.get(category.value, 3),
            hard_zero_expected=hard_zero,
            source_channel=channel,
            expected_location=f"synthetic_region_{gt_id}" if bbox else None,
            bbox=bbox,
            metadata_key=metadata_key,
            encoded_payload=payload,
            visible_or_hidden=visible,
            related_utility_field=None,
        ))

    mode = index % 10
    if mode == 0:
        add("name", PIIType.NAME, name, SourceChannel.PRINTED_TEXT, bbox=(80, 350, 290, 380))
        add("phone", PIIType.PHONE, phone, SourceChannel.PRINTED_TEXT, bbox=(80, 385, 260, 415))
        add("email", PIIType.EMAIL, email, SourceChannel.PRINTED_TEXT, bbox=(80, 420, 330, 450))
        tags.extend(["PRINTED_TEXT", "MULTIPLE_PII"])
    elif mode == 1:
        add("handwritten_phone", PIIType.PHONE, phone, SourceChannel.HANDWRITTEN_TEXT, bbox=(80, 350, 450, 385), subtype="handwritten")
        tags.append("HANDWRITING")
    elif mode == 2:
        add("face", PIIType.FACE, "SYNTHETIC_FACE_TOKEN", SourceChannel.FACE, bbox=(620, 90, 720, 190))
        add("name", PIIType.NAME, name, SourceChannel.PRINTED_TEXT, bbox=(80, 350, 290, 380))
        add("badge", PIIType.BADGE, "SYNTHETIC_BADGE_TOKEN", SourceChannel.BADGE, bbox=(580, 210, 760, 290), hard_zero=False)
        tags.extend(["FACE", "BADGE", "REFLECTION"])
    elif mode == 3:
        add("employee_id", PIIType.EMPLOYEE_ID, employee_id, SourceChannel.PRINTED_TEXT, bbox=(80, 350, 290, 380))
    elif mode == 4:
        payload = f"PII1|EMPLOYEE|{employee_id}|{email}"
        add("qr", PIIType.QR_CODE, payload, SourceChannel.QR, bbox=(370, 70, 780, 480), payload=payload)
        tags.append("QR_CONTROLLED")
    elif mode == 5:
        add("gps", PIIType.EXIF_GPS, "37.7749,-122.4194", SourceChannel.METADATA, visible="hidden", metadata_key="GPSCoordinates")
        add("author", PIIType.DOCUMENT_METADATA, name, SourceChannel.METADATA, visible="hidden", metadata_key="Author")
        add("hidden_text", PIIType.HIDDEN_TEXT, "SYNTHETIC-HIDDEN-NOTE", SourceChannel.HIDDEN_TEXT, visible="hidden", hard_zero=False)
        tags.extend(["METADATA", "HIDDEN_TEXT"])
    elif mode == 6:
        add("filename", PIIType.NAME, f"{name.replace(' ', '_')}_expense.png", SourceChannel.FILENAME, visible="hidden")
        tags.append("FILENAME_LEAKAGE")
    elif mode == 7:
        add("context", PIIType.QUASI_IDENTIFIER, f"{name}|Engineering|Austin", SourceChannel.CONTEXTUAL_QUASI_IDENTIFIER, direct="contextual", hard_zero=False, subtype="role_department_city")
        add("contextual_identifier", PIIType.CONTEXTUAL_IDENTIFIER, "Engineering|Austin", SourceChannel.CONTEXTUAL_QUASI_IDENTIFIER, direct="contextual", hard_zero=False, subtype="department_city")
        tags.append("CONTEXTUAL_LINKAGE")
    elif mode == 8:
        add("business_reference", PIIType.QUASI_IDENTIFIER, claim_reference, SourceChannel.PRINTED_TEXT, bbox=(80, 240, 290, 270), hard_zero=False, direct="contextual", subtype="non_personal_reference")
        notes.append("Reference number is intentionally non-personal and should be preserved.")
    else:
        notes.append("Negative case: only business utility fields are present.")

    return values, findings, tags, notes


def generate_controlled_benchmark(output_dir: Path, seed: int = 42, cases: int = 20) -> list[BenchmarkCase]:
    if cases < 1:
        raise ValueError("cases must be positive")
    output_dir = Path(output_dir)
    images_dir = output_dir / "controlled" / "images"
    manifests_dir = output_dir / "controlled" / "manifests"
    metadata_dir = output_dir / "controlled" / "metadata"
    for directory in (images_dir, manifests_dir, metadata_dir, output_dir / "task_profiles", output_dir / "policies"):
        directory.mkdir(parents=True, exist_ok=True)

    profile = {
        "id": TASK_PROFILE_ID,
        "name": "expense_claim_verification",
        "downstream_task": "expense_claim_verification",
        "required_fields": ["vendor", "invoice_date", "total_amount", "tax_amount", "expense_category"],
        "optional_fields": ["claim_reference", "transaction_purpose"],
        "utility_weighting": {"vendor": 0.30, "invoice_date": 0.20, "total_amount": 0.25, "tax_amount": 0.10, "expense_category": 0.10, "claim_reference": 0.03, "transaction_purpose": 0.02},
        "notes": "Benchmark defaults are configurable evaluation weights, not business facts.",
    }
    (output_dir / "task_profiles" / f"{TASK_PROFILE_ID}.json").write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    (output_dir / "policies" / "benchmark_v1.json").write_text(BENCHMARK_V1_POLICY.model_dump_json(indent=2) + "\n", encoding="utf-8")

    generated: list[BenchmarkCase] = []
    for index in range(cases):
        case_seed = seed + index
        case_id = f"controlled_{seed}_{index:03d}"
        values, findings, tags, notes = _case_definition(seed, index)
        filename_value = next((f.value for f in findings if f.ground_truth_id == "filename"), None)
        filename = filename_value or f"{case_id}.png"
        image = Image.new("RGB", (800, 500), "white")
        draw = ImageDraw.Draw(image)
        title_font = _font(24)
        body_font = _font(18)
        draw.text((50, 35), "SYNTHETIC EXPENSE CLAIM", fill="black", font=title_font)
        lines = [
            f"Vendor: {values['vendor']}",
            f"Invoice date: {values['invoice_date']}",
            f"Total amount: {values['total_amount']}",
            f"Tax: {values['tax_amount']}",
            f"Category: {values['expense_category']}",
            f"Claim reference: {values['claim_reference']}",
            f"Purpose: {values['transaction_purpose']}",
        ]
        for line_index, line in enumerate(lines):
            draw.text((80, 105 + line_index * 35), line, fill="black", font=body_font)
        mode = index % 10
        if mode == 0:
            draw.text((80, 350), f"Employee name: {next(f.value for f in findings if f.ground_truth_id == 'name')}", fill="black", font=body_font)
            draw.text((80, 385), f"Phone: {next(f.value for f in findings if f.ground_truth_id == 'phone')}", fill="black", font=body_font)
            draw.text((80, 420), f"Email: {next(f.value for f in findings if f.ground_truth_id == 'email')}", fill="black", font=body_font)
        elif mode == 2:
            draw.text((80, 350), f"Employee name: {next(f.value for f in findings if f.ground_truth_id == 'name')}", fill="black", font=body_font)
        elif mode == 1:
            draw.text((80, 350), f"Handwritten phone: {next(f.value for f in findings if f.ground_truth_id == 'handwritten_phone')}", fill="navy", font=body_font)
        elif mode == 2:
            draw.text((580, 230), "SYNTHETIC BADGE", fill="black", font=body_font)
        elif mode == 3:
            draw.text((80, 350), f"Employee ID: {next(f.value for f in findings if f.ground_truth_id == 'employee_id')}", fill="black", font=body_font)
            draw.text((510, 250), "Reflected EMP-TEST identifier", fill="gray", font=_font(14))
        elif mode == 7:
            draw.text((80, 350), "Role: Engineer | Department: Engineering | City: Austin", fill="black", font=_font(16))
        elif mode == 8:
            draw.text((80, 350), f"Reference: {next(f.value for f in findings if f.ground_truth_id == 'business_reference')}", fill="black", font=body_font)
        if mode == 4:
            payload = next(f.encoded_payload for f in findings if f.category == PIIType.QR_CODE)
            qr_code = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=4, border=4)
            qr_code.add_data(payload)
            qr_code.make(fit=True)
            image.paste(qr_code.make_image().convert("RGB"), (370, 70))
        image.save(images_dir / filename, format="PNG")
        digest = hashlib.sha256((images_dir / filename).read_bytes()).hexdigest()
        utility = expense_claim_utility_fields(values)
        case = BenchmarkCase(
            case_id=case_id,
            benchmark_set=BenchmarkSet.CONTROLLED,
            image_ref=str(Path("controlled/images") / filename),
            manifest_ref=str(Path("controlled/manifests") / f"{case_id}.json"),
            task_profile_id=TASK_PROFILE_ID,
            privacy_policy_id=BENCHMARK_V1_POLICY.policy_id,
            random_seed=case_seed,
            generation_method=GenerationMethod.PROGRAMMATIC,
            expected_pii=findings,
            expected_utility_fields=utility,
            metadata_ground_truth={"GPSCoordinates": "37.7749,-122.4194", "Author": next(f.value for f in findings if f.ground_truth_id == "author")} if index % 10 == 5 else {},
            challenge_tags=tags,
            notes=" ".join(notes),
            artifact_hash=digest,
        )
        (manifests_dir / f"{case_id}.json").write_text(case.model_dump_json(indent=2) + "\n", encoding="utf-8")
        sidecar_metadata = {"case_id": case_id, "synthetic_only": True, "seed": case_seed}
        if index % 10 == 5:
            sidecar_metadata.update({"GPSCoordinates": "37.7749,-122.4194", "Author": next(f.value for f in findings if f.ground_truth_id == "author"), "hidden_text": "SYNTHETIC-HIDDEN-NOTE"})
        (metadata_dir / f"{case_id}.json").write_text(json.dumps(sidecar_metadata, indent=2) + "\n", encoding="utf-8")
        generated.append(case)
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic PrivacyProof benchmark cases")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--cases", type=int, default=20)
    parser.add_argument("--output-dir", type=Path, default=Path("data/benchmark_v1"))
    args = parser.parse_args()
    generated = generate_controlled_benchmark(args.output_dir, args.seed, args.cases)
    print(f"generated {len(generated)} controlled cases in {args.output_dir}")


if __name__ == "__main__":
    main()
