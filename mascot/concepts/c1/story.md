# Glim, the sandbox-trace mascot (concept c1)

**Name:** Glim (it rhymes with "swim")
**Species:** Firefly

## Story

Glim (it rhymes with "swim") is a small firefly, and its name is an old word for a light. When you run `sandbox-trace run -- <command>`, Glim flies with the command and every process it forks, and its lantern leaves a dotted trail of light: one timeline for each sandbox. When the command ends, Glim turns around at the last bead and follows the trail backwards; wherever a task was asleep, it hops to the task that woke it, until it is back at the start. Every bead it passes is a slice of time with one cause (CPU, a syscall, a page fault, the run queue, a disk wait or a DNS wait), so the slices add up exactly to the wall time. Snib keeps the sandbox shut, and Glim shows where the time inside it went.

## The picture

Glim faces left, back toward the start of the run. The trail leaves its lantern, drops down and runs back left under it. The newest beads, next to the lantern, are the biggest and brightest. The oldest beads, at the far end, are the smallest.

## Palette

Ten colors and transparent. The key is the character that stands for the color in `grid32.json` and `grid16.json`.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#1b2838` | Ink | The 1 px outline of the head, wings, neck, lantern and trail beads. Eyes and mouth. |
| `h` | `#f3fff9` | Highlight | The lit top-left rim of the head and wings, and the eye catchlights. In the 32 grid, also the glint on the lantern. |
| `t` | `#a6ecd6` | Light | The light band on the head (32 grid) and the fill of the wings. |
| `f` | `#4fc7a8` | Body | The head. |
| `s` | `#2f978d` | Shade | The right side and lower part of the head, and the neck. |
| `d` | `#226b75` | Deep shade | The lowest edge of the head, the shadow side of the neck, and the antennae. |
| `p` | `#ff8fa3` | Blush | Cheeks. |
| `y` | `#f7ffa8` | Glow core | The bright core of the lantern and of the newest trail bead. |
| `g` | `#dff35a` | Glow | The lantern rim, the cores of the trail beads, and the second catchlight in each eye: Glim's eyes reflect its own lantern. |
| `G` | `#9fca2e` | Glow shade | The lower right of the lantern and of the two big beads. |
| `.` | transparent | | Background. |

## Drawing rules

The craft rules are the same as Snib's. Light comes from the top-left: the top and left edges are lit, and the right side and the bottom are in shade. Every part has a 1 px Ink outline. The antennae are the exception: they are 1 px Deep shade lines with no outline, like Snib's antenna stalk, so they still show on a dark background. The only single pixels are planned details: the catchlights in the eyes and the cores of the trail beads. The 32 grid has at least 1 empty pixel on every side. The 16 grid is drawn on its own for the favicon and fills its tile, like Snib's favicon.
