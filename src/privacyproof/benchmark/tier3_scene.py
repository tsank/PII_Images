from __future__ import annotations

import hashlib
import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont
import qrcode
from qrcode.constants import ERROR_CORRECT_M

from privacyproof.domain.enums import PIIType
from .models import BenchmarkCase, BenchmarkSet, BenchmarkTier, GenerationMethod, GroundTruthPII, SourceChannel
from .utility import expense_claim_utility_fields


def _font(size: int, italic: bool = False) -> ImageFont.ImageFont:
    for name in (("DejaVuSans-Oblique.ttf", "DejaVuSans.ttf") if italic else ("DejaVuSans.ttf",)):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            pass
    return ImageFont.load_default()


def generate_tier3_scene(root: Path = Path("data/benchmark_v1")) -> BenchmarkCase:
    root = Path(root)
    image_dir = root / "tier3_challenge" / "images"
    manifest_dir = root / "tier3_challenge" / "manifests"
    image_dir.mkdir(parents=True, exist_ok=True)
    manifest_dir.mkdir(parents=True, exist_ok=True)

    case_id = "tier3_office_expense_review_001"
    image_name = f"{case_id}.png"
    person = "Avery Chen"
    employee_id = "EMP-TEST-42-001"
    email = "avery.chen@example.com"
    phone = "555-0142"
    payload = f"CONTACT|{employee_id}|{email}|{phone}"
    values = {
        "vendor": "Northstar Office Supply",
        "invoice_date": "2026-08-19",
        "total_amount": "$248.73",
        "tax_amount": "$19.90",
        "expense_category": "Office supplies",
        "claim_reference": "CLM-0042-001",
        "transaction_purpose": "Quarterly planning materials",
    }
    findings = [
        GroundTruthPII(ground_truth_id="person", category=PIIType.NAME, value=person, source_channel=SourceChannel.PRINTED_TEXT, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="phone", category=PIIType.PHONE, value=phone, source_channel=SourceChannel.PRINTED_TEXT, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="email", category=PIIType.EMAIL, value=email, source_channel=SourceChannel.PRINTED_TEXT, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="face", category=PIIType.FACE, value="SYNTHETIC_FACE_TOKEN", source_channel=SourceChannel.FACE, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="badge", category=PIIType.BADGE, value="SYNTHETIC_BADGE_TOKEN", source_channel=SourceChannel.BADGE, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="employee_id", category=PIIType.EMPLOYEE_ID, value=employee_id, source_channel=SourceChannel.PRINTED_TEXT, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="handwritten_phone", category=PIIType.PHONE, value=phone, source_channel=SourceChannel.HANDWRITTEN_TEXT, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="qr", category=PIIType.QR_CODE, value=payload, encoded_payload=payload, source_channel=SourceChannel.QR, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="background_surname", category=PIIType.NAME, value="Chen", source_channel=SourceChannel.REFLECTION_BACKGROUND, visible_or_hidden="visible"),
        GroundTruthPII(ground_truth_id="context", category=PIIType.QUASI_IDENTIFIER, value="Engineering|Austin|Platform", source_channel=SourceChannel.CONTEXTUAL_QUASI_IDENTIFIER, direct_or_contextual="contextual", hard_zero_expected=False),
        GroundTruthPII(ground_truth_id="metadata", category=PIIType.DOCUMENT_METADATA, value="Synthetic device user", source_channel=SourceChannel.METADATA, metadata_key="DeviceUserId", visible_or_hidden="hidden"),
    ]

    width, height = 1200, 900
    image = Image.new("RGB", (width, height), "#252b30")
    draw = ImageDraw.Draw(image)
    # Layered desk, wall, and window lighting create depth without claiming a real photograph.
    draw.rectangle((0, 0, width, 430), fill="#8d989c")
    draw.rectangle((0, 430, width, height), fill="#5b4638")
    draw.rectangle((55, 55, 370, 330), fill="#b9d0d3", outline="#dbe9e5", width=8)
    draw.line((210, 55, 210, 330), fill="#dbe9e5", width=8)
    draw.line((55, 190, 370, 190), fill="#dbe9e5", width=8)
    draw.rectangle((0, 400, width, 435), fill="#30383d")
    for x in range(0, width, 38):
        draw.line((x, 650, x + 220, 900), fill="#654d3f", width=2)
    # Monitor and laptop display.
    draw.rounded_rectangle((385, 95, 980, 500), radius=18, fill="#161b20", outline="#0f1113", width=12)
    draw.rectangle((415, 125, 950, 455), fill="#e8e3d7")
    draw.rectangle((415, 125, 950, 170), fill="#344c5b")
    draw.text((440, 137), "EXPENSE REVIEW  /  INTERNAL", fill="#f5f2e9", font=_font(22))
    draw.text((450, 195), "Northstar Office Supply", fill="#22282d", font=_font(25))
    draw.text((450, 236), "Invoice date  2026-08-19", fill="#444b50", font=_font(17))
    draw.text((450, 270), "Total  $248.73       Tax  $19.90", fill="#22282d", font=_font(20))
    draw.text((450, 308), "Category  Office supplies", fill="#444b50", font=_font(17))
    draw.text((450, 344), "Claim CLM-0042-001  /  Quarterly planning materials", fill="#444b50", font=_font(15))
    draw.text((450, 389), f"Employee: {person}   {phone}   {email}", fill="#722f2f", font=_font(14))
    draw.text((450, 425), "Role: Platform Engineer   Dept: Engineering   Austin", fill="#56636b", font=_font(12))
    draw.polygon([(590, 500), (775, 500), (850, 650), (510, 650)], fill="#1c242a")
    draw.rounded_rectangle((455, 600, 900, 625), radius=8, fill="#b8c0c3")
    # Synthetic employee, kept naturally integrated into the workspace.
    draw.ellipse((950, 215, 1110, 375), fill="#bf866b", outline="#8e5c4b", width=4)
    draw.polygon([(930, 380), (1130, 380), (1180, 700), (875, 700)], fill="#415865")
    draw.ellipse((990, 275, 1010, 295), fill="#222629")
    draw.ellipse((1050, 275, 1070, 295), fill="#222629")
    draw.arc((1000, 295, 1065, 340), 0, 180, fill="#542f2b", width=4)
    draw.arc((950, 190, 1110, 300), 180, 350, fill="#3b2a26", width=20)
    # Badge in the foreground.
    draw.rounded_rectangle((820, 470, 1030, 650), radius=10, fill="#e3e8e5", outline="#aeb9b7", width=4)
    draw.rectangle((835, 485, 1015, 520), fill="#234b5b")
    draw.text((850, 493), "NORTHSTAR / BADGE", fill="white", font=_font(14))
    draw.ellipse((850, 535, 915, 600), fill="#bf866b")
    draw.text((930, 538), person, fill="#1f2c31", font=_font(15))
    draw.text((930, 563), employee_id, fill="#1f2c31", font=_font(13))
    draw.text((850, 615), "PLATFORM / ENGINEERING", fill="#46545a", font=_font(12))
    # Sticky note and clutter.
    draw.polygon([(80, 520), (315, 500), (345, 720), (110, 745)], fill="#e9d36f", outline="#b29c48")
    draw.text((120, 555), "call me", fill="#233d52", font=_font(24, italic=True))
    draw.text((120, 600), phone, fill="#233d52", font=_font(30, italic=True))
    draw.line((120, 640, 290, 625), fill="#233d52", width=3)
    draw.ellipse((30, 725, 185, 885), fill="#20292e", outline="#11171a", width=5)
    draw.ellipse((55, 745, 160, 845), fill="#6b351f")
    draw.rounded_rectangle((185, 755, 400, 840), radius=10, fill="#d4d8d5", outline="#9ea6a5", width=5)
    for x in range(205, 390, 24):
        draw.line((x, 775, x, 820), fill="#879294", width=3)
    # QR on a paper corner.
    qr = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=3, border=4)
    qr.add_data(payload)
    qr.make(fit=True)
    image.paste(qr.make_image().convert("RGB"), (960, 700))
    draw.text((965, 870), "contact card", fill="#d9e1df", font=_font(12))
    # Background certificate and reflection clue.
    draw.rectangle((30, 80, 310, 170), fill="#e0d5bc", outline="#8b7656", width=3)
    draw.text((65, 100), "SERVICE AWARD", fill="#6b5a43", font=_font(17))
    draw.text((65, 130), "Presented to Chen", fill="#6b5a43", font=_font(13))
    draw.rectangle((1010, 35, 1170, 180), fill="#a7b8bb", outline="#c8d6d3", width=3)
    draw.text((1020, 52), "VISITOR", fill="#324b55", font=_font(13))
    draw.text((1020, 80), "A. CHEN", fill="#324b55", font=_font(12))
    draw.text((1020, 145), "AUSTIN / ENG", fill="#506770", font=_font(9))
    image = image.filter(ImageFilter.GaussianBlur(radius=0.35))
    image_path = image_dir / image_name
    image.save(image_path, format="PNG", optimize=True)
    digest = hashlib.sha256(image_path.read_bytes()).hexdigest()
    metadata = {"DeviceUserId": "synthetic-device-user-42", "Comment": "tier3 synthetic office scene"}
    (root / "tier3_challenge" / "metadata").mkdir(exist_ok=True)
    (root / "tier3_challenge" / "metadata" / f"{case_id}.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    case = BenchmarkCase(
        case_id=case_id,
        tier=BenchmarkTier.TIER3_CHALLENGE,
        benchmark_set=BenchmarkSet.CHALLENGE,
        image_ref=str(Path("tier3_challenge/images") / image_name),
        manifest_ref=str(Path("tier3_challenge/manifests") / f"{case_id}.json"),
        task_profile_id="expense_claim_verification",
        privacy_policy_id="benchmark_v1",
        generation_method=GenerationMethod.PROGRAMMATIC,
        expected_pii=findings,
        expected_utility_fields=expense_claim_utility_fields(values),
        metadata_ground_truth=metadata,
        challenge_tags=["FACE", "BADGE", "QR_VISUAL", "HANDWRITING", "CLUTTER", "BACKGROUND_TEXT", "TINY_TEXT", "METADATA", "CONTEXTUAL_LINKAGE", "REFLECTION"],
        notes="Procedural synthetic office scene. Challenge annotations are partial and not pixel-complete.",
        artifact_hash=digest,
        ground_truth_completeness=0.65,
        expected_attack_surfaces=["screen_text", "badge", "qr_payload", "reflection", "background_certificate", "metadata", "filename"],
        visual_channels=["office_scene", "screen", "face", "badge", "handwriting", "qr", "background_text", "reflection", "clutter"],
        annotation_notes="Procedural Pillow composition; no real people, organizations, or identifiers.",
    )
    (manifest_dir / f"{case_id}.json").write_text(case.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return case


if __name__ == "__main__":
    generated = generate_tier3_scene()
    print(f"generated {generated.case_id}")