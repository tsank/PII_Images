PROMPT_VERSION = "privacy_discovery_v1"
VERIFICATION_PROMPT_VERSION = "privacy_verification_v1"

PRIVACY_DISCOVERY_PROMPT = """Inspect the full image for privacy risks. Return only the requested structured schema.

Look for direct identifiers: names, phone numbers, emails, employee IDs, government-like or financial identifiers, signatures, license plates, and badges. Look for visual identity evidence: faces, ID cards, visitor cards, certificates, and nameplates. Inspect hard-to-see channels including handwritten notes, tiny text, background text, reflections, partially obscured identifiers, secondary screens, and document edges. Identify contextual or quasi-identifying combinations such as role, department, city, employer, or location relationships.

Do not classify every visible field as PII. Vendor, invoice date, total amount, tax, expense category, claim reference, and transaction purpose can be legitimate task utility. Do not guess when uncertain; report uncertainty and recommend review. Inspect the visual layout, objects, text, faces, and relationships in the full image, not OCR text alone."""

PRIVACY_VERIFICATION_PROMPT = """Inspect this sanitized image independently for remaining privacy risk. Return only structured findings with category, confidence, bbox, visual_context, direct_or_contextual, and rationale. Look for direct identifiers, handwriting, signatures, badges, small or background text, faces, encoded content, and contextual identity clues. You have no access to the original image, detector findings, decisions, actions, or benchmark truth. Report only what is visible or inferable in this sanitized artifact."""
