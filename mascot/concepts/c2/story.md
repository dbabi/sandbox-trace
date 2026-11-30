# Whit, a mascot concept for sandbox-trace (c2)

<p align="center">
<img src="grid32.png" alt="Whit, a teal scops owl with a white face disc, gold eyes, one eye narrowed, holding a gold stopwatch" width="128">
<img src="grid16.png" alt="Whit at 16 px, favicon version" width="64">
</p>

**Name:** Whit (it rhymes with "bit").

**Species:** a small scops owl, the eared kind.

## Story

Whit is a small scops owl that stays awake while every task in the sandbox sleeps. Its name comes from the owl's old call, "tu-whit, tu-who", and from "every whit": its gold stopwatch times each millisecond of a container start, from `sandbox-trace run` to the last exit. When a task was asleep, Whit narrows one eye and asks the owl's question, "Who woke you?", then follows the waker back, hop by hop, until the CPU, syscall, page-fault, run-queue, block I/O and DNS pieces add up to the whole wall time. Like any owl, it can turn its head almost all the way round, so it reads the critical path backwards, from the end. Its gold eyes and watch match the padlock of its cousin Snib: Snib keeps the sandbox shut, and Whit tells you where its time went.

## Palette

Nine colors and transparent. The gold, gold shade and blush are the same hexes as Snib's, so the two read as one family. The body is teal, not purple, so the two are never confused.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#15303d` | Ink | The 1 px outline of the body, tufts, watch and feet. Eye rims, pupils, the lid of the narrowed eye, the wing edges, the watch hands and the crown. |
| `h` | `#effffa` | Highlight | The facial disc, eye catchlights and the watch face. |
| `t` | `#a6e8dc` | Light | The lit left edge, the top of the head and the lit edge of the left tuft. The shaded right edge of the disc and the lower rim of the watch face. |
| `f` | `#5cc3b5` | Body | Feathers, and the brow V between the two halves of the disc. |
| `s` | `#33939a` | Shade | The right side of the body and the right tuft. |
| `d` | `#246775` | Deep shade | The bottom band and the lower right rim. |
| `g` | `#ffcc4d` | Gold | Upper irises, the beak's lit corner, the lit side of the watch bezel, the crown and the feet. |
| `G` | `#e0902f` | Gold shade | Lower irises, the beak, the shaded side of the bezel, the crown and the feet. |
| `p` | `#ff8fb8` | Blush | Cheeks. |
| `.` | transparent | | Background. |

Light comes from the top-left, as for Snib: the left edge and the top of the head are lit, the right side and the bottom are in shade. The outline is Ink, not black.

## Sizes and files

| File | What it is |
|---|---|
| `grid32.json` | The 32 × 32 master, with at least 1 empty pixel on every side. |
| `grid16.json` | The 16 × 16 favicon, drawn on its own. Both eyes are open here: at 16 px the narrowed eye reads as a closed one. Like Snib's 16 grid, it fills its tile and its feet have no outline. |
| `grid32.png`, `grid16.png` | Renders at 16x. `grid32-1x.png` and `grid16-1x.png` are the real size. |
| `silhouette32.png`, `silhouette16.png` | Solid silhouettes at 8x. |
| `compare-snib.png`, `compare-snib-dark.png` | Whit next to Snib on white (4x) and on GitHub dark (2x). |
| `build32.py`, `build16.py` | The record of how the grids are drawn. Each rewrites its grid JSON. |
| `check.py` | Checks size, color count, the empty border, the outline and lone pixels, and writes the silhouette grid. |
| `try/` | Earlier rounds and comparison sheets. |
