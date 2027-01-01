#!/usr/bin/env python3
"""Build transparent SECENTRAL logo assets from the selected RGB artwork.

The source artwork has a softly varying navy backdrop, so a single chroma-key
color leaves either a dark fringe or holes in the shield.  This tool fits that
backdrop from the outer canvas, derives a soft alpha matte from the residual,
and removes the background contribution from anti-aliased edge pixels.
"""

from __future__ import annotations

import argparse
from collections import deque
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter


def polynomial_features(x: np.ndarray, y: np.ndarray) -> np.ndarray:
    return np.stack(
        (
            np.ones_like(x),
            x,
            y,
            x * x,
            x * y,
            y * y,
            x * x * x,
            x * x * y,
            x * y * y,
            y * y * y,
        ),
        axis=-1,
    )


def fit_background(rgb: np.ndarray) -> np.ndarray:
    height, width, _ = rgb.shape
    yy, xx = np.mgrid[0:height, 0:width]
    x = xx.astype(np.float32) / max(width - 1, 1) * 2.0 - 1.0
    y = yy.astype(np.float32) / max(height - 1, 1) * 2.0 - 1.0
    features = polynomial_features(x, y)

    border = max(56, round(min(width, height) * 0.075))
    sample_mask = (
        (yy < border)
        | (yy >= height - border)
        | (xx < border)
        | (xx >= width - border)
    )
    sample_indices = np.flatnonzero(sample_mask.ravel())[::6]
    sample_features = features.reshape(-1, features.shape[-1])[sample_indices]
    sample_rgb = rgb.reshape(-1, 3)[sample_indices]

    # Wing tips may enter the outer sampling band.  Iterative robust fitting
    # discards those high-residual pixels while retaining the textured backdrop.
    keep = np.ones(sample_indices.size, dtype=bool)
    coefficients = np.zeros((sample_features.shape[1], 3), dtype=np.float32)
    for _ in range(4):
        coefficients = np.linalg.lstsq(
            sample_features[keep], sample_rgb[keep], rcond=None
        )[0]
        residual = np.linalg.norm(sample_rgb - sample_features @ coefficients, axis=1)
        keep = residual <= min(14.0, float(np.quantile(residual, 0.94)))

    return np.clip(features @ coefficients, 0.0, 255.0)


def dilate(mask: np.ndarray, iterations: int) -> np.ndarray:
    expanded = mask.copy()
    for _ in range(iterations):
        padded = np.pad(expanded, 1, mode="constant")
        expanded = (
            padded[1:-1, 1:-1]
            | padded[:-2, 1:-1]
            | padded[2:, 1:-1]
            | padded[1:-1, :-2]
            | padded[1:-1, 2:]
            | padded[:-2, :-2]
            | padded[:-2, 2:]
            | padded[2:, :-2]
            | padded[2:, 2:]
        )
    return expanded


def connected_subject(alpha: np.ndarray) -> np.ndarray:
    """Keep the emblem connected to its central shield and reject background noise."""
    height, width = alpha.shape
    # Only a confidently visible core is allowed to establish connectivity.
    # A small dilation then restores its antialiased fringe without admitting
    # the source backdrop's low-contrast paper texture.
    candidate = alpha >= 0.16
    seed_x, seed_y = width // 2, height // 2
    if not candidate[seed_y, seed_x]:
        raise RuntimeError("central emblem seed was classified as background")

    connected = np.zeros((height, width), dtype=bool)
    connected[seed_y, seed_x] = True
    queue: deque[tuple[int, int]] = deque(((seed_y, seed_x),))
    while queue:
        y, x = queue.popleft()
        for ny, nx in ((y - 1, x), (y + 1, x), (y, x - 1), (y, x + 1)):
            if (
                0 <= ny < height
                and 0 <= nx < width
                and candidate[ny, nx]
                and not connected[ny, nx]
            ):
                connected[ny, nx] = True
                queue.append((ny, nx))
    return dilate(connected, 3)


def connected_component(candidate: np.ndarray, seed_y: int, seed_x: int) -> np.ndarray:
    height, width = candidate.shape
    if not candidate[seed_y, seed_x]:
        raise RuntimeError("component seed is outside the candidate mask")
    connected = np.zeros((height, width), dtype=bool)
    connected[seed_y, seed_x] = True
    queue: deque[tuple[int, int]] = deque(((seed_y, seed_x),))
    while queue:
        y, x = queue.popleft()
        for ny, nx in ((y - 1, x), (y + 1, x), (y, x - 1), (y, x + 1)):
            if (
                0 <= ny < height
                and 0 <= nx < width
                and candidate[ny, nx]
                and not connected[ny, nx]
            ):
                connected[ny, nx] = True
                queue.append((ny, nx))
    return connected


def erode(mask: np.ndarray, iterations: int) -> np.ndarray:
    contracted = mask.copy()
    for _ in range(iterations):
        padded = np.pad(contracted, 1, mode="constant")
        contracted = (
            padded[1:-1, 1:-1]
            & padded[:-2, 1:-1]
            & padded[2:, 1:-1]
            & padded[1:-1, :-2]
            & padded[1:-1, 2:]
            & padded[:-2, :-2]
            & padded[:-2, 2:]
            & padded[2:, :-2]
            & padded[2:, 2:]
        )
    return contracted


def shield_interior_mask(width: int, height: int) -> np.ndarray:
    """Protect the dark shield interior from being mistaken for navy backdrop."""
    mask = Image.new("L", (width, height), 0)
    draw = ImageDraw.Draw(mask)
    draw.polygon(
        (
            (round(width * 0.500), round(height * 0.194)),
            (round(width * 0.651), round(height * 0.310)),
            (round(width * 0.645), round(height * 0.592)),
            (round(width * 0.500), round(height * 0.855)),
            (round(width * 0.355), round(height * 0.592)),
            (round(width * 0.349), round(height * 0.310)),
        ),
        fill=255,
    )
    mask = mask.filter(ImageFilter.GaussianBlur(radius=1.35))
    return np.asarray(mask, dtype=np.float32) / 255.0


def rgba_from_matte(rgb: np.ndarray, background: np.ndarray, alpha: np.ndarray) -> Image.Image:
    alpha[alpha < 0.02] = 0.0

    # Unmix the fitted backdrop from partially transparent edge pixels.
    safe_alpha = np.maximum(alpha[..., None], 0.055)
    foreground = (rgb - (1.0 - alpha[..., None]) * background) / safe_alpha
    foreground = np.where(alpha[..., None] >= 0.995, rgb, foreground)
    foreground = np.clip(foreground, 0.0, 255.0).astype(np.uint8)
    alpha_u8 = np.rint(alpha * 255.0).astype(np.uint8)
    foreground[alpha_u8 == 0] = 0
    return Image.fromarray(np.dstack((foreground, alpha_u8)), mode="RGBA")


def extract_navy_alpha(source: Image.Image) -> Image.Image:
    rgb = np.asarray(source.convert("RGB"), dtype=np.float32)
    background = fit_background(rgb)
    residual = np.linalg.norm(rgb - background, axis=2)

    # Background texture remains below the lower bound; antialiased emblem
    # edges transition smoothly; the painted emblem becomes fully opaque.
    lower, upper = 10.0, 34.0
    alpha = np.clip((residual - lower) / (upper - lower), 0.0, 1.0)
    alpha = alpha * alpha * (3.0 - 2.0 * alpha)
    alpha *= connected_subject(alpha)
    alpha = np.maximum(alpha, shield_interior_mask(rgb.shape[1], rgb.shape[0]))
    return rgba_from_matte(rgb, background, alpha)


def extract_checker_alpha(source: Image.Image) -> Image.Image:
    """Turn an image generator's baked neutral checkerboard into real alpha."""
    rgb = np.asarray(source.convert("RGB"), dtype=np.float32)
    height, width, _ = rgb.shape
    yy, xx = np.mgrid[0:height, 0:width]
    parity = ((xx // 16) + (yy // 16)) & 1
    chroma = rgb.max(axis=2) - rgb.min(axis=2)
    neutral = (chroma <= 4.0) & (rgb.mean(axis=2) >= 220.0)

    levels: list[float] = []
    for value in (0, 1):
        samples = rgb[(parity == value) & neutral].mean(axis=1)
        if samples.size == 0:
            raise RuntimeError("could not estimate baked checkerboard colors")
        levels.append(float(np.median(samples)))

    background_scalar = np.where(parity == 0, levels[0], levels[1]).astype(np.float32)
    background = np.repeat(background_scalar[..., None], 3, axis=2)
    residual = np.linalg.norm(rgb - background, axis=2)

    lower, upper = 5.5, 38.0
    alpha = np.clip((residual - lower) / (upper - lower), 0.0, 1.0)
    alpha = alpha * alpha * (3.0 - 2.0 * alpha)
    alpha *= connected_subject(alpha)
    return rgba_from_matte(rgb, background, alpha)


def checker_silhouette(source: Image.Image) -> np.ndarray:
    """Recover a closed emblem silhouette from a baked checkerboard image."""
    rgb = np.asarray(source.convert("RGB"), dtype=np.float32)
    height, width, _ = rgb.shape
    chroma = rgb.max(axis=2) - rgb.min(axis=2)
    background_candidate = (rgb.min(axis=2) >= 218.0) & (chroma <= 15.0)

    # Flood the light neutral checkerboard from every canvas edge.  Neutral
    # highlights enclosed by the emblem are deliberately not considered outside.
    padded = np.pad(background_candidate, 1, mode="constant", constant_values=True)
    outside_padded = connected_component(padded, 0, 0)
    outside = outside_padded[1:-1, 1:-1]
    subject_candidate = ~outside

    # Reject any isolated generator noise that is not attached to the emblem.
    subject = connected_component(subject_candidate, height // 2, width // 2)

    yy, xx = np.mgrid[0:height, 0:width]
    parity = ((xx // 16) + (yy // 16)) & 1
    neutral = (chroma <= 4.0) & (rgb.mean(axis=2) >= 220.0)
    levels: list[float] = []
    for value in (0, 1):
        samples = rgb[(parity == value) & neutral].mean(axis=1)
        levels.append(float(np.median(samples)))
    checker = np.where(parity == 0, levels[0], levels[1]).astype(np.float32)
    residual = np.linalg.norm(rgb - checker[..., None], axis=2)
    edge_alpha = np.clip((residual - 5.0) / 34.0, 0.0, 1.0)
    edge_alpha = edge_alpha * edge_alpha * (3.0 - 2.0 * edge_alpha)

    interior = erode(subject, 1)
    alpha = np.where(interior, 1.0, edge_alpha)
    alpha *= dilate(subject, 1)
    return alpha.astype(np.float32)


def extract_with_mask(source: Image.Image, mask_source: Image.Image) -> Image.Image:
    if source.size != mask_source.size:
        raise RuntimeError("source and mask source must have identical dimensions")
    rgb = np.asarray(source.convert("RGB"), dtype=np.float32)
    background = fit_background(rgb)
    alpha = checker_silhouette(mask_source)
    return rgba_from_matte(rgb, background, alpha)


def extract_alpha(source: Image.Image) -> Image.Image:
    rgb = np.asarray(source.convert("RGB"), dtype=np.float32)
    border = np.concatenate(
        (rgb[:24].reshape(-1, 3), rgb[-24:].reshape(-1, 3), rgb[:, :24].reshape(-1, 3), rgb[:, -24:].reshape(-1, 3)),
        axis=0,
    )
    if float(np.median(border)) >= 180.0:
        return extract_checker_alpha(source)
    return extract_navy_alpha(source)


def alpha_bbox(image: Image.Image, threshold: int = 3) -> tuple[int, int, int, int]:
    alpha = np.asarray(image.getchannel("A"))
    ys, xs = np.nonzero(alpha > threshold)
    if xs.size == 0:
        raise RuntimeError("transparent logo has no visible pixels")
    return int(xs.min()), int(ys.min()), int(xs.max() + 1), int(ys.max() + 1)


def square_asset(
    image: Image.Image,
    size: int,
    *,
    compact: bool = False,
    padding_ratio: float = 0.035,
) -> Image.Image:
    left, top, right, bottom = alpha_bbox(image)
    if compact:
        center = (left + right) / 2.0
        visible_height = bottom - top
        compact_width = min(right - left, round(visible_height * 1.03))
        left = max(left, round(center - compact_width / 2.0))
        right = min(right, left + compact_width)

    crop = image.crop((left, top, right, bottom))
    padding = max(1, round(size * padding_ratio))
    available = size - padding * 2
    scale = min(available / crop.width, available / crop.height)
    resized = crop.resize(
        (max(1, round(crop.width * scale)), max(1, round(crop.height * scale))),
        Image.Resampling.LANCZOS,
    )
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.alpha_composite(
        resized,
        ((size - resized.width) // 2, (size - resized.height) // 2),
    )
    return canvas


def wide_asset(image: Image.Image, width: int = 768, height: int = 512) -> Image.Image:
    left, top, right, bottom = alpha_bbox(image)
    crop = image.crop((left, top, right, bottom))
    padding = max(1, round(min(width, height) * 0.025))
    scale = min((width - padding * 2) / crop.width, (height - padding * 2) / crop.height)
    resized = crop.resize(
        (max(1, round(crop.width * scale)), max(1, round(crop.height * scale))),
        Image.Resampling.LANCZOS,
    )
    canvas = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    canvas.alpha_composite(
        resized,
        ((width - resized.width) // 2, (height - resized.height) // 2),
    )
    return canvas


def composite_preview(image: Image.Image, background: tuple[int, int, int]) -> Image.Image:
    canvas = Image.new("RGBA", image.size, (*background, 255))
    canvas.alpha_composite(image)
    return canvas.convert("RGB")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--mask-source", type=Path)
    parser.add_argument("--preview", action="store_true")
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    source = Image.open(args.source)
    if args.mask_source:
        master = extract_with_mask(source, Image.open(args.mask_source))
    else:
        master = extract_alpha(source)
    full = square_asset(master, 512)
    compact = square_asset(master, 512, compact=True, padding_ratio=0.045)
    wide = wide_asset(master)

    master.save(args.output_dir / "secentral-logo-winged-master.png", optimize=True)
    full.save(args.output_dir / "secentral-logo-winged-full.png", optimize=True)
    compact.save(args.output_dir / "secentral-logo-winged-compact.png", optimize=True)
    wide.save(args.output_dir / "secentral-logo-winged-wide.png", optimize=True)
    compact.save(
        args.output_dir / "favicon.ico",
        format="ICO",
        sizes=((16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128)),
    )

    if args.preview:
        composite_preview(master, (5, 7, 13)).save(
            args.output_dir / "preview-dark.png", optimize=True
        )
        composite_preview(master, (246, 249, 255)).save(
            args.output_dir / "preview-light.png", optimize=True
        )


if __name__ == "__main__":
    main()
