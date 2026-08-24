from pathlib import Path

from PIL import Image
import qrcode

from privacyproof.attack.base import AttackInput
from privacyproof.attack.filename_attack import FilenamePrivacyAttack
from privacyproof.attack.metadata_attack import MetadataPrivacyAttack
from privacyproof.attack.qr_attack import QRPrivacyAttack


def test_hash_safe_filename_has_no_attack_finding(tmp_path: Path) -> None:
    image = tmp_path / "sanitized-a1b2c3d4e5f6.png"
    Image.new("RGB", (40, 40), "white").save(image)
    assert FilenamePrivacyAttack().attack(AttackInput(image)) == []


def test_metadata_attack_finds_obscure_sensitive_key(tmp_path: Path) -> None:
    image = tmp_path / "clean.png"
    Image.new("RGB", (10, 10), "white").save(image)
    findings = MetadataPrivacyAttack().attack(AttackInput(image, {"PrivateDeviceUser": "synthetic-user"}))
    assert findings and findings[0].success


def test_non_pii_qr_is_not_attack_success(tmp_path: Path) -> None:
    image = tmp_path / "qr.png"
    Image.new("RGB", (300, 300), "white").save(image)
    code = qrcode.make("EXPENSE|REFERENCE|NON_PII").convert("RGB")
    Image.open(image).paste(code, (0, 0))
    Image.open(image).save(image)
    assert QRPrivacyAttack().attack(AttackInput(image)) == []
