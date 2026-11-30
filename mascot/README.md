# Whit, the sandbox-trace mascot

<p align="center">
<img src="sandbox-trace-mascot.png" alt="Whit, the sandbox-trace mascot: a teal scops owl with a white face, gold eyes and a gold stopwatch" width="128">
<img src="icons/icon-64.png" alt="Whit at 64 px" width="64">
<img src="icons/favicon-32.png" alt="Whit at 32 px" width="32">
<img src="icons/favicon-16.png" alt="Whit at 16 px, the favicon" width="16">
</p>

This page is the style guide for Whit: the story, the palette, the sizes, the rules, the files and how to rebuild them.

## Story

Whit (it rhymes with "bit") is a small scops owl, the eared kind. Its name comes from the owl's call, "tu-whit, tu-who". It also comes from "every whit", which means every last bit.

Whit stays awake while the tasks in a sandbox sleep. It holds a gold stopwatch. The watch times a container start, from `sandbox-trace run` to the last exit. When a task was asleep, Whit asks the owl's question: "Who woke you?" Then it follows the waker back, hop by hop, from the end of the run to the start. In the end, the pieces add up to the whole wall time: CPU in user space and in syscalls, page faults, run-queue wait, block I/O wait and DNS wait.

Whit is a cousin of Snib, the agentbox mascot. Snib keeps the sandbox shut. Whit tells you where its time went.

## Palette

Nine colors and transparent for the art. Two more colors, `W` and `K`, appear only as page backgrounds in `review/sheet.png`. Ink, Gold, Gold shade and Blush have the same hexes as Snib's, so the two mascots look like one family. The body is teal, not purple, so the two are never confused. The key is the character that stands for the color in the grid JSON files.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#2a1f45` | Ink | The 1 px outline of the body, tufts, watch, crown and feet. Eye rims, pupils, wing lines and watch hands. The outline and the holes of the wordmark letters. |
| `h` | `#effffa` | Highlight | The facial disc, eye glints and the watch face. Background of the banner and the social preview. |
| `t` | `#a6e8dc` | Light | The lit left edge, the top of the head and the left tuft. The right edge of the disc and the lower rim of the watch face. In the banner and the social preview: the lit top of each letter, the drop shadow, the ground shadow and the frame. |
| `f` | `#5cc3b5` | Body | Feathers, the brow between the two halves of the disc, and the lit corner of each foot. The fill of the wordmark. |
| `s` | `#33939a` | Shade | The right side of the body, the right tuft and the feet. |
| `d` | `#246775` | Deep shade | The bottom band and the lower right edge. The tagline. |
| `g` | `#ffcc4d` | Gold | Upper irises, the lit corner of the beak, the top and left side of the watch case, the crown. |
| `G` | `#e0902f` | Gold shade | Lower irises, the beak, the right side and bottom of the watch case, the crown. |
| `p` | `#ff8fb8` | Blush | Cheeks. |
| `.` | transparent | | Background. The corners of the banner. |
| `W` | `#ffffff` | Review white | Only in `review/sheet.png`: the white page. |
| `K` | `#0d1117` | Review dark | Only in `review/sheet.png`: the GitHub dark page. |

Light comes from the top-left. The top and left edges are lit. The right side and the bottom are in shade. The outline is Ink, not pure black.

## Sizes

Every art pixel must cover a whole number of screen pixels. So show Whit only at a whole-number multiple of its grid.

| Art | Show it at | Files |
|---|---|---|
| 16 × 16 grid | 16 px | `icons/favicon-16.png` |
| 32 × 32 grid | 32 px or a multiple: 64, 128, 256, 512 | `icons/favicon-32.png`, `icons/icon-*.png`, `sandbox-trace-mascot.png`, `sandbox-trace-mascot.svg` |
| Banner, 160 × 40 grid | 640 px wide (4x) in a README. The file is 1280 × 320 (8x). | `banner.png` |
| Social preview, 160 × 80 grid | Upload it as it is: 1280 × 640 (8x). | `social-preview.png` |

- **No CSS (GitHub READMEs):** use a PNG at least as big as the display size. Set `width` to the PNG width divided by a whole number. For the 512 px PNG, that is 256, 128, 64 or 32. Never set `width` larger than the PNG.
- **With CSS:** add `image-rendering: pixelated;` before you scale a PNG up. The SVG has no fixed size: set `width` and `height` to a multiple of 32.
- **Minimum size:** never show the 32 grid below 32 px. For 16 px, use `icons/favicon-16.png`. Do not shrink the 32 grid. The banner minimum is 320 px wide (2x). Smaller, the tagline does not read.
- **Clear space:** leave 4 art pixels of empty space on every side of Whit. The 32 grid already has an empty border of 1 to 3 pixels. This rule does not apply to icons and favicons.

Paths below are relative to this folder. From the top-level README, put `mascot/` in front of each path.

```html
<!-- the 512 px PNG at a quarter: 4 screen px per art pixel -->
<img src="sandbox-trace-mascot.png" alt="Whit, the sandbox-trace mascot" width="128">
<img src="banner.png" alt="sandbox-trace: where sandbox time goes" width="640">

<!-- favicons -->
<link rel="icon" type="image/png" sizes="16x16" href="icons/favicon-16.png">
<link rel="icon" type="image/png" sizes="32x32" href="icons/favicon-32.png">
```

## Do

- Use the files as they are, at the sizes above.
- Put Whit on a flat background: transparent, white, GitHub dark, or a palette color. The banner and the social preview use Highlight `#effffa`.
- Show Whit and Snib at the same scale. Both are 32 × 32 grids.
- Write alt text that names Whit, for example `alt="Whit, the sandbox-trace mascot"`.

## Do not

- Do not smooth. No bilinear or bicubic resizing, no anti-aliasing, no blur. Do not save as JPEG or another lossy format: use PNG or SVG.
- Do not scale by a fraction, such as 1.5x or `width="100"`. Do not stretch: both axes get the same scale.
- Do not recolor. Use no color outside the palette: no tints, gradients, opacity, filters, drop shadows or glows.
- Do not flip or rotate Whit. The light comes from the top-left.
- Do not change Whit. Put no text or logo on the body. Keep the tufts, the stopwatch, the cheeks and the feet.

## Files

| File | Size (px) | What it is |
|---|---|---|
| `sandbox-trace-mascot.png` | 512 × 512 | The main image: the 32 grid at 16x. Show it at `width="128"`. |
| `sandbox-trace-mascot.svg` | 32 × 32 viewBox | For web pages that size it with CSS. |
| `banner.png` | 1280 × 320 | Top of the main README, at `width="640"`. The corners are transparent and rounded. |
| `social-preview.png` | 1280 × 640 | GitHub repo Settings, Social preview. Fully opaque, because some sites show transparency as black. |
| `icons/favicon-16.png` | 16 × 16 | Browser tab. Drawn from the 16 grid. |
| `icons/favicon-32.png` | 32 × 32 | Browser tab on high-density screens: the 32 grid at 1x. |
| `icons/icon-64.png`, `icon-128.png`, `icon-256.png` | 64, 128, 256 | App and document icons: the 32 grid at 2x, 4x and 8x. |
| `review/sheet.png` | 544 × 288 | For review only. The mascot at 1x, 2x and 4x, and both favicons at 1x and 4x, on white and on GitHub dark. |
| `src/grid32.json` | 32 × 32 | **The master.** Every file above comes from it, except `favicon-16.png` and the 16 px copies in `review/sheet.png`. |
| `src/grid16.json` | 16 × 16 | The 16 grid, drawn on its own for `favicon-16.png`. It has no wing lines and no crown, and its beak sits below the eyes. Its feet are bare Shade pixels, with no outline. |
| `src/banner.json`, `src/social-preview.json` | 160 × 40, 160 × 80 | Grids that `tools/build.py` writes. Do not edit them: the next build overwrites them. |
| `tools/build.py` | | Rebuilds every file above from the two masters, then checks each one. |
| `tools/px.py` | | Renders a grid JSON to PNG and SVG. |

## Concepts

`concepts/` keeps the five first concepts from the design panel, as drawn,
before refinement: `c1` Glim (a firefly), `c2` Whit, `c3` Mowdie (a mole),
`c4` Keek (a diving bell) and `c5` Clew (a spider). Three judges scored them
on pixel craft, story and fit next to Snib, out of 30 in total: c2 22, c4 22,
c5 19, c1 17.5, c3 16. Whit and Keek tied. The craft judge picked Whit, and
the other two picked Keek. Whit went on to be refined. Each folder has the
grids, a 16x render and the concept's story. The build does not use them.

## Edit the art

The tools are Python 3 with the standard library only. `-I` runs Python in isolated mode: files in the current folder and `PYTHON*` environment variables cannot change what runs.

`tools/px.py` comes from dbabi/agentbox (`mascot/tools/px.py`, Apache-2.0, same owner). Its second line says so. Change it in agentbox first, then copy it here and put back line 2 (the attribution), so that both mascots render the same way.

### Grid format

```json
{
  "palette": {".": "transparent", "o": "#2a1f45", "f": "#5cc3b5"},
  "rows": [".oo.", "offo", ".oo."]
}
```

One character is one pixel. Every row must have the same width, and every character must be a palette key.

### Change Whit

1. Edit `src/grid32.json`. If the change must show at 16 px, edit `src/grid16.json` too. The two files must have the same palette.
2. Run `python3 -I tools/build.py`. It finds its files from its own path, so it works from any folder.
3. Look at `review/sheet.png`. The face must still read at 1x. Then look at `banner.png` and `social-preview.png`.

`build.py` stops with `build.py: FAIL: ...` and exit code 1 at the first failed check. It checks these things:

- The masters: the size, the palette (at most 10 colors, the same in both files), the 1 px empty border of the 32 grid and its closed Ink outline.
- Every PNG: the size, that every pixel is a palette color, and that every pixel matches its grid at its scale.
- The SVG: its rects draw the 32 grid exactly.
- The banner, the social preview and the sheet: they hold the mascot pixels exactly.

Two runs write the same bytes. The wordmark and tagline letters are pixel fonts in `build.py`, in `WORD` and `TINY`. To change the tagline, edit `TAGLINE`, and add each letter it needs to `TINY`.

To render one grid on its own, run these commands from this folder:

```sh
out=$(mktemp -d)
python3 -I tools/px.py src/grid32.json "$out/whit"            # $out/whit.png at 16x (512 px) and $out/whit.svg
python3 -I tools/px.py src/grid32.json "$out/whit-1x" --scale 1  # $out/whit-1x.png at real size (32 px)
```

### Drawing rules

- Use only palette colors.
- Light from the top-left: highlights on the top and left edges, shade on the right and bottom.
- Draw a 1 px Ink outline around the body and every prop.
- Exception: on the 16 grid, the feet are bare Shade pixels with no outline.
- Draw inner Ink lines, such as the wing lines, as pure 45° steps (1-1-1), or as runs that only grow or only shrink (1-1-2-2). Never step 1-2-1.
- No anti-aliasing and no stray pixels. A pixel that touches no pixel of its own color must be a planned detail: an eye glint, a pupil, the lit corner of the beak, the crown, a foot or a cheek.
- Keep a 1 px empty border around the 32 grid.
- At 16 px, leave out each detail that does not survive. Redraw the 16 grid. Do not shrink the 32 grid.
