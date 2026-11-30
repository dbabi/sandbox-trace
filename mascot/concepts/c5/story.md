# Clew, the sandbox-trace mascot (concept c5)

<p align="center">
<img src="grid32.png" alt="Clew, a teal jumping spider with big glossy eyes, hanging from a gold thread" width="128">
<img src="grid16.png" alt="Clew on the 16 grid, for the favicon" width="64">
</p>

**Name:** Clew (say "clue").

**Species:** jumping spider (family Salticidae).

## Story

Clew is a small jumping spider that never goes anywhere without a golden safety line. Its name is the old word for a ball of thread, like the one Theseus followed back out of the labyrinth, which is why a hint is still called a clue. When a container is slow to start, Clew begins at the very end and climbs back up its line: wherever a task was asleep, it feels which strand woke it and follows that one, hop by hop, until it reaches the start. On the way, its four front eyes sort every stretch into CPU, syscalls, page faults, run-queue waits, disk and DNS, and the pieces add up to the exact wall time. It keeps one line per sandbox, so runc, crun and gVisor each get their own timeline to compare.

## Palette

Eight colors and transparent. Ink and Blush are Snib's exact colors, and the thread uses Snib's Gold shade, so the two read as one family. The body is teal, not purple.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#2a1f45` | Ink | The 1 px outline of the body and the legs. The eyes and the mouth. Same Ink as Snib. |
| `h` | `#f2fffc` | Highlight | Catchlights in all four eyes. The glint on the top-left of the body. |
| `t` | `#a3eedc` | Light | The lit top edge and upper-left edge of the body. |
| `f` | `#4fcab8` | Body | The body. The legs on the left, the lit side. |
| `s` | `#2e94a0` | Shade | The right side of the body. The legs on the right, the shaded side. The second catchlight in each big eye. On the 16 grid, all the legs. |
| `d` | `#22617a` | Deep shade | The underside of the body. |
| `p` | `#ff8fb8` | Blush | Cheeks. Same Blush as Snib. |
| `G` | `#e0902f` | Gold | The silk line Clew hangs from. 1 px, no outline, like Snib's antenna stalk. |
| `.` | transparent | | Background. |

Light comes from the top-left. The 32 grid keeps a 1 px empty border. The 16 grid is drawn on its own for the favicon: the side eyes are left out there, because at that size they would touch the outline.

## Files

| File | What it is |
|---|---|
| `grid32.json` | The master, 32 x 32. |
| `grid16.json` | The favicon master, 16 x 16, drawn on its own. |
| `grid32.png`, `grid16.png` | Renders at 16x. `grid32-1x.png` and `grid16-1x.png` are real size. The `.svg` files are the same pixels. |
| `silhouette32.png` | The 32 grid in solid black at 8x. |
| `review32.png`, `review16.png` | Each grid at 1x, 2x and 4x (the 16 also at 8x) on white and GitHub dark, the silhouette, and Snib at the same size. Made with `review.py`. |
| `work/` | Drafts v1 to v14 and s16a to s16k. From `work/`, `python3 -I build.py v14.py out32.json` and `python3 -I build.py s16k.py out16.json` rebuild the rows of the two masters. |
