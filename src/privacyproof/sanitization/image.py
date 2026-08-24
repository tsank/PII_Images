from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw


def mask_regions(source_path: Path, output_path: Path, boxes: list[tuple[float, float, float, float]]) -> int:
    image = Image.open(source_path).convert("RGB")
    draw = ImageDraw.Draw(image)
    count = 0
    for box in boxes:
        x1, y1, x2, y2 = (int(value) for value in box)
        clipped = (max(0, x1), max(0, y1), min(image.width, x2), min(image.height, y2))
        if clipped[2] > clipped[0] and clipped[3] > clipped[1]:
            draw.rectangle(clipped, fill="black")
            count += 1
    image.save(output_path, format="PNG")
    return count
