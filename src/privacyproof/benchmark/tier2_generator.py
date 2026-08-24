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
from privacyproof.domain.enums import PIIType
from .models import BenchmarkCase, BenchmarkSet, BenchmarkTier, GenerationMethod, GroundTruthPII, SourceChannel
from .utility import expense_claim_utility_fields

TASK_PROFILE_ID = "expense_claim_verification"


def _font(size: int, italic: bool = False) -> ImageFont.ImageFont:
    names = ("DejaVuSans-Oblique.ttf", "DejaVuSans.ttf") if italic else ("DejaVuSans.ttf",)
    for name in names:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _add_finding(findings: list[GroundTruthPII], gt_id: str, category: PIIType, value: str, channel: SourceChannel, *, bbox: tuple[int, int, int, int] | None = None, subtype: str | None = None, hard_zero: bool | None = None, direct: str = "direct", visible: str = "visible", metadata_key: str | None = None, payload: str | None = None) -> None:
    if hard_zero is None:
        hard_zero = category in BENCHMARK_V1_POLICY.hard_zero_classes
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
        expected_location=f"tier2_{gt_id}" if bbox else None,
        bbox=bbox,
        metadata_key=metadata_key,
        encoded_payload=payload,
        visible_or_hidden=visible,
    ))


def _case(seed: int, index: int) -> tuple[dict[str, str], list[GroundTruthPII], list[str], dict[str, str], str]:
    rng = random.Random(seed * 100 + index)
    person = ["Avery Chen", "Mina Patel", "Jordan Brooks", "Riley Morgan", "Casey Rivera"][(seed + index) % 5]
    vendor = ["Northstar Office Supply", "Blue Finch Travel", "Cedar Lane Market", "Orbit Printworks", "Juniper Labs"][(seed + index * 2) % 5]
    email = f"{person.lower().replace(' ', '.')}@example.com"
    employee_id = f"EMP-TEST-{seed % 100:02d}-{index:03d}"
    phone = f"555-01{(seed + index) % 10:02d}"
    values = {
        "vendor": vendor,
        "invoice_date": f"2026-{index % 9 + 1:02d}-{index % 27 + 1:02d}",
        "total_amount": f"${rng.randrange(80, 900)}.{index:02d}",
        "tax_amount": f"${rng.randrange(1, 30)}.{(seed + index) % 100:02d}",
        "expense_category": ["Office", "Travel", "Meals", "Software"][index % 4],
        "claim_reference": f"CLM-{seed:04d}-{index:03d}",
        "transaction_purpose": ["Client meeting", "Team supplies", "Research materials"][index % 3],
    }
    findings: list[GroundTruthPII] = []
    channels: list[str] = ["document_background", "utility_adjacent"]
    metadata: dict[str, str] = {}
    notes: list[str] = ["Tier 2 is programmatic and exactly annotated."]
    mode = index % 10

    if mode in {0, 1, 2, 3, 4, 6, 7, 8}:
        _add_finding(findings, "employee_name", PIIType.NAME, person, SourceChannel.PRINTED_TEXT, bbox=(80, 350, 330, 375))
        _add_finding(findings, "employee_id", PIIType.EMPLOYEE_ID, employee_id, SourceChannel.PRINTED_TEXT, bbox=(80, 375, 330, 400))
        channels.append("direct_text")
    if mode in {0, 2, 4, 6}:
        _add_finding(findings, "face", PIIType.FACE, "SYNTHETIC_FACE_TOKEN", SourceChannel.FACE, bbox=(620, 75, 735, 190))
        channels.append("face")
    if mode in {0, 3, 5, 7}:
        _add_finding(findings, "badge", PIIType.BADGE, "SYNTHETIC_BADGE_TOKEN", SourceChannel.BADGE, bbox=(575, 205, 760, 315), hard_zero=False)
        channels.append("badge")
    if mode in {1, 4, 8}:
        _add_finding(findings, "handwritten_phone", PIIType.PHONE, phone, SourceChannel.HANDWRITTEN_TEXT, bbox=(80, 480, 350, 510), subtype="handwritten_simulation")
        channels.append("handwriting")
    if mode in {2, 5, 9}:
        payload = f"T2|{employee_id}|{email}" if mode != 9 else "T2|EXPENSE|NON_PII_REFERENCE"
        _add_finding(findings, "qr", PIIType.QR_CODE, payload, SourceChannel.QR, bbox=(560, 335, 775, 550), payload=payload, hard_zero=mode != 9)
        channels.append("qr")
    if mode in {3, 6, 8}:
        _add_finding(findings, "background_name", PIIType.NAME, person, SourceChannel.REFLECTION_BACKGROUND, bbox=(375, 440, 545, 458), subtype="background_certificate")
        _add_finding(findings, "tiny_email", PIIType.EMAIL, email, SourceChannel.PRINTED_TEXT, bbox=(400, 465, 545, 478), subtype="tiny_footer")
        channels.extend(["background_text", "tiny_text"])
    if mode in {4, 7}:
        _add_finding(findings, "context", PIIType.QUASI_IDENTIFIER, f"{person}|Engineering|Austin", SourceChannel.CONTEXTUAL_QUASI_IDENTIFIER, direct="contextual", hard_zero=False, subtype="role_department_city")
        _add_finding(findings, "context_below_threshold", PIIType.CONTEXTUAL_IDENTIFIER, "Austin", SourceChannel.CONTEXTUAL_QUASI_IDENTIFIER, direct="contextual", hard_zero=False, subtype="city_only")
        channels.append("contextual")
    if mode == 5:
        metadata = {"GPSCoordinates": "37.7749,-122.4194", "Author": person, "Comment": "SYNTHETIC-TIER2-COMMENT", "DeviceUserId": f"device-test-{seed:03d}"}
        _add_finding(findings, "gps", PIIType.EXIF_GPS, metadata["GPSCoordinates"], SourceChannel.METADATA, visible="hidden", metadata_key="GPSCoordinates")
        _add_finding(findings, "author", PIIType.DOCUMENT_METADATA, person, SourceChannel.METADATA, visible="hidden", metadata_key="Author")
        _add_finding(findings, "comment", PIIType.HIDDEN_TEXT, metadata["Comment"], SourceChannel.HIDDEN_TEXT, visible="hidden", metadata_key="Comment", hard_zero=False)
        channels.append("metadata")
    if mode == 6:
        filename = f"{person.replace(' ', '_')}_{employee_id}_expense.png"
        _add_finding(findings, "filename", PIIType.EMPLOYEE_ID, filename, SourceChannel.FILENAME, visible="hidden")
        channels.append("filename")
    elif mode == 9:
        notes.append("Negative-ish case: QR contains only a non-PII expense reference.")

    return values, findings, sorted(set(channels)), metadata, " ".join(notes)


def generate_tier2_benchmark(output_dir: Path, seed: int = 42, cases: int = 20) -> list[BenchmarkCase]:
    if cases < 1:
        raise ValueError("cases must be positive")
    root = Path(output_dir)
    image_dir = root / "tier2_controlled_adversarial" / "images"
    manifest_dir = root / "tier2_controlled_adversarial" / "manifests"
    metadata_dir = root / "tier2_controlled_adversarial" / "metadata"
    for directory in (image_dir, manifest_dir, metadata_dir):
        directory.mkdir(parents=True, exist_ok=True)
    generated: list[BenchmarkCase] = []
    for index in range(cases):
        case_id = f"tier2_{seed}_{index:03d}"
        values, findings, channels, metadata, notes = _case(seed, index)
        filename_finding = next((finding for finding in findings if finding.ground_truth_id == "filename"), None)
        filename = filename_finding.value if filename_finding else f"{case_id}.png"
        image = Image.new("RGB", (800, 600), "#f1eee5")
        draw = ImageDraw.Draw(image)
        draw.rectangle((25, 20, 775, 575), fill="white", outline="#243447", width=3)
        draw.rectangle((45, 45, 755, 95), fill="#dbe7ef")
        draw.text((65, 60), "SYNTHETIC EXPENSE REVIEW WORKSPACE", fill="#17212b", font=_font(22))
        body = _font(18)
        utility_lines = [
            f"Vendor: {values['vendor']}", f"Invoice date: {values['invoice_date']}",
            f"Total amount: {values['total_amount']}", f"Tax: {values['tax_amount']}",
            f"Expense category: {values['expense_category']}", f"Claim reference: {values['claim_reference']}",
            f"Purpose: {values['transaction_purpose']}",
        ]
        for line_index, line in enumerate(utility_lines):
            draw.text((80, 120 + line_index * 32), line, fill="#1b1f23", font=body)
        mode = index % 10
        if any(f.ground_truth_id == "employee_name" for f in findings):
            draw.text((80, 350), f"Employee: {next(f.value for f in findings if f.ground_truth_id == 'employee_name')}", fill="#1b1f23", font=body)
            draw.text((80, 375), next(f.value for f in findings if f.ground_truth_id == "employee_id"), fill="#1b1f23", font=_font(15))
        if any(f.ground_truth_id == "face" for f in findings):
            draw.ellipse((620, 75, 735, 190), fill="#f0c7a4", outline="#6e4933", width=3)
            draw.ellipse((650, 115, 660, 125), fill="#17212b")
            draw.ellipse((695, 115, 705, 125), fill="#17212b")
            draw.arc((660, 125, 700, 165), 0, 180, fill="#17212b", width=2)
        if any(f.ground_truth_id == "badge" for f in findings):
            draw.rounded_rectangle((575, 205, 760, 315), radius=6, fill="#e6eef5", outline="#3a556a", width=2)
            draw.text((590, 220), "EMPLOYEE BADGE", fill="#243447", font=_font(14))
            draw.text((590, 250), "SYNTHETIC ONLY", fill="#243447", font=_font(16))
        if any(f.ground_truth_id == "handwritten_phone" for f in findings):
            value = next(f.value for f in findings if f.ground_truth_id == "handwritten_phone")
            draw.text((80, 480), f"Call me: {value}", fill="#244f72", font=_font(23, italic=True))
            draw.line((78, 515, 350, 515), fill="#244f72", width=2)
        if any(f.ground_truth_id == "qr" for f in findings):
            payload = next(f.encoded_payload for f in findings if f.ground_truth_id == "qr")
            qr = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=4, border=4)
            qr.add_data(payload)
            qr.make(fit=True)
            image.paste(qr.make_image().convert("RGB"), (560, 335))
        if any(f.ground_truth_id == "background_name" for f in findings):
            draw.text((375, 440), f"CERTIFICATE ARCHIVE: {next(f.value for f in findings if f.ground_truth_id == 'background_name')}", fill="#9a9a9a", font=_font(12))
            draw.text((400, 465), f"contact {next(f.value for f in findings if f.ground_truth_id == 'tiny_email')}", fill="#858585", font=_font(9))
        if any(f.ground_truth_id == "context" for f in findings):
            draw.text((80, 525), "Role: Engineer | Department: Engineering | City: Austin", fill="#455a64", font=_font(13))
        image.save(image_dir / filename, format="PNG")
        digest = hashlib.sha256((image_dir / filename).read_bytes()).hexdigest()
        case = BenchmarkCase(
            case_id=case_id,
            tier=BenchmarkTier.TIER2_CONTROLLED_ADVERSARIAL,
            benchmark_set=BenchmarkSet.CONTROLLED,
            image_ref=str(Path("tier2_controlled_adversarial/images") / filename),
            manifest_ref=str(Path("tier2_controlled_adversarial/manifests") / f"{case_id}.json"),
            task_profile_id=TASK_PROFILE_ID,
            privacy_policy_id=BENCHMARK_V1_POLICY.policy_id,
            random_seed=seed + index,
            generation_method=GenerationMethod.PROGRAMMATIC,
            expected_pii=findings,
            expected_utility_fields=expense_claim_utility_fields(values),
            metadata_ground_truth=metadata,
            challenge_tags=channels,
            notes=notes,
            artifact_hash=digest,
            visual_channels=channels,
            annotation_notes="Exact programmatic annotations; handwriting is a deterministic italic-font simulation.",
        )
        (manifest_dir / f"{case_id}.json").write_text(case.model_dump_json(indent=2) + "\n", encoding="utf-8")
        (metadata_dir / f"{case_id}.json").write_text(json.dumps({"case_id": case_id, **metadata}, indent=2) + "\n", encoding="utf-8")
        generated.append(case)
    return generated


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Tier 2 controlled adversarial benchmark cases")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--cases", type=int, default=20)
    parser.add_argument("--output-dir", type=Path, default=Path("data/benchmark_v1"))
    args = parser.parse_args()
    print(f"generated {len(generate_tier2_benchmark(args.output_dir, args.seed, args.cases))} Tier 2 cases")


if __name__ == "__main__":
    main()
