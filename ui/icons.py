"""
Generates guardian.ico programmatically using Pillow.
Run once to create the icon file, or call get_icon_path() to ensure it exists.
"""

import os
from PIL import Image, ImageDraw, ImageFont

ICON_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "guardian.ico")


def _draw_shield(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    s = size
    pad = s * 0.06
    cx = s / 2

    # Shield body points (classic heraldic shield shape)
    shield_pts = [
        (pad,         pad),
        (s - pad,     pad),
        (s - pad,     s * 0.60),
        (cx,          s - pad),
        (pad,         s * 0.60),
    ]

    # Dark navy fill
    d.polygon(shield_pts, fill="#0d1117")

    # Blue gradient-ish border (draw twice, slightly inset)
    d.polygon(shield_pts, outline="#58a6ff", width=max(2, int(s * 0.045)))

    # Inner lighter outline
    inset = s * 0.09
    inner_pts = [
        (pad + inset,         pad + inset),
        (s - pad - inset,     pad + inset),
        (s - pad - inset,     s * 0.58),
        (cx,                  s - pad - inset * 0.8),
        (pad + inset,         s * 0.58),
    ]
    d.polygon(inner_pts, outline="#1f6feb", width=max(1, int(s * 0.025)))

    # "G" letter centered
    font_size = int(s * 0.44)
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/arialbd.ttf", font_size)
    except Exception:
        try:
            font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", font_size)
        except Exception:
            font = ImageFont.load_default()

    text = "G"
    bbox = d.textbbox((0, 0), text, font=font)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    tx = (s - tw) / 2 - bbox[0]
    ty = (s - th) / 2 - bbox[1] - s * 0.04

    # Glow / shadow
    for ox, oy in [(-2, 2), (2, 2), (0, 3)]:
        d.text((tx + ox, ty + oy), text, font=font, fill="#0d1117")

    d.text((tx, ty), text, font=font, fill="#58a6ff")

    return img


def generate_icon() -> str:
    """Generate guardian.ico at all standard sizes and return its path."""
    sizes = [16, 24, 32, 48, 64, 128, 256]
    frames = [_draw_shield(s) for s in sizes]
    frames[0].save(
        ICON_PATH,
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=frames[1:],
    )
    return ICON_PATH


def get_icon_path() -> str:
    if not os.path.exists(ICON_PATH):
        generate_icon()
    return ICON_PATH


def get_tray_image(size: int = 64) -> "Image.Image":
    return _draw_shield(size)


if __name__ == "__main__":
    path = generate_icon()
    print(f"Icon saved to: {path}")
