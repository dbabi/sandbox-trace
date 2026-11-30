# Keek, the sandbox-trace mascot (concept c4)

<p align="center">
<img src="grid32.png" alt="Keek, a small teal diving bell with brass porthole eyes, little feet and a striped band of tape round its rim, hanging from a thin line" width="128">
<img src="grid16.png" alt="Keek on the 16 grid" width="64">
</p>

- **Name:** Keek. Say it like "peek". It is a Scots word for a quick look, and it reads the same backwards.
- **Species:** a small diving-bell probe with brass porthole eyes and two feet. It hangs from a thin line.

## Story

Keek is a small diving bell with feet. Its name is a Scots word for a quick look. When you run `sandbox-trace run`, the host lowers Keek on a thin line into the new sandbox. Its brass portholes watch the command and every process the command forks. Nothing is installed in the sandbox: Keek hangs on its line, and the line takes everything Keek sees back up to the host. A strip of timeline tape is wound round Keek's rim, with one stripe for each cause: user CPU, syscalls, page faults, run-queue wait, disk and DNS. Some stripes are round the back, in the shade. When the command ends, Keek reads the tape backwards from the last moment. Each time a task slept, Keek follows the task that woke it, so the stripes add up to exactly the time on the clock. That is why its name reads the same in both directions.

Keek and Snib are siblings. Snib keeps the room sealed. Keek is the guest who is allowed to look inside. Keek has also been lowered into runc, crun and gVisor sandboxes to compare them.

## Palette

Ten colors and transparent. Both grids use only these. The body ramp is Keek's own teal. The four accent colors are the same as Snib's, so the two mascots look good side by side.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#16293a` | Ink | The 1 px outline of the bell, the rim, the feet and the collar where the line goes in. The glass of the portholes. The mouth. |
| `h` | `#effff8` | Highlight | The lit arc on the top-left of the dome. The glints in the eyes. |
| `t` | `#aaf0d6` | Light | The lit cap of the dome. |
| `f` | `#48c9a5` | Body | The front of the bell. The lit corner of each foot. |
| `s` | `#2b9a92` | Shade | The right side of the bell, the feet and the second glint in each eye. |
| `d` | `#206a7c` | Deep shade | The last column on the right, the line Keek hangs from, and the tape where it goes round into the shade. |
| `g` | `#ffcc4d` | Brass | The lit top and left of each porthole rim. A tape stripe. The same as Snib's Gold. |
| `G` | `#e0902f` | Brass shade | The shaded bottom and right of each porthole rim. A tape stripe. The same as Snib's Gold shade. |
| `p` | `#ff8fb8` | Blush | The cheeks. A tape stripe. The same as Snib's Blush. |
| `v` | `#a48df5` | Violet | A tape stripe. It is Snib's Body color: a nod to Keek's sibling. |
| `.` | transparent | | Background. |

## Craft notes

- Light comes from the top-left. The dome has a lit arc on its top-left and a lit cap. The right side of the bell is in shade, with Deep shade in the last column. Each porthole rim is Brass on the top and left and Brass shade on the bottom and right. The right end of the tape band goes into Deep shade.
- The outline is 1 px of Ink. The line Keek hangs from is 1 px of Deep shade with no outline, like Snib's antenna stalk. It runs up to 1 px below the top edge, so it looks like it continues out of the frame.
- Only these pixels touch no other pixel of their own color, and each one is planned: the eye glints (`h` and `s`) and the lit corner of each foot (`f`).
- The 32 grid has at least 1 empty pixel on every side.
- The 16 grid is a separate drawing, not a shrunk copy. At 16 px, a full brass ring around each eye looked like goggles. So each eye on the 16 grid is a 2 × 3 block of dark glass with a brass arc on its lit top-left side. The feet are 3 px of Shade with no outline, like Snib's 16 grid.
- Keek is not a box. It has no text on it, and it is not based on any existing mascot or logo.

## Files

| File | What it is |
|---|---|
| `grid32.json` | The 32 × 32 master. |
| `grid32.png`, `grid32.svg` | The master at 16x (512 px), and as an SVG. |
| `grid32-1x.png` | The master at real size (32 px). |
| `grid16.json` | The 16 × 16 favicon grid, drawn separately. |
| `grid16.png`, `grid16-1x.png` | The 16 grid at 16x and at real size. |
| `silhouette32.png` | The master in solid black at 8x, to check the silhouette. |
| `review-sheet.png` | Keek and Snib side by side at 1x, 2x and 4x, on white and on GitHub dark, with silhouettes. |
| `check.py` | Checks a grid: its size, the color count, the empty border and pixels with no neighbor of the same color. It can also write a silhouette copy. |
| `sheet.py` | Makes a review sheet from grids. |
| `r1/` to `r8/` | The earlier design rounds. |

Render with `python3 -I ../../tools/px.py grid32.json grid32` (from this folder) (add `--scale 1` for real size).
