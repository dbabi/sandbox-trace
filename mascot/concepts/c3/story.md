# Mowdie, the sandbox-trace mascot (concept c3)

<img src="grid32.png" alt="Mowdie, a terracotta mole with a gold headlamp, waving" width="256">

- **Name:** Mowdie. It rhymes with "cloudy".
- **Species:** mole (a common mole, drawn as a round chibi with spade paws).

## Story

Mowdie (it rhymes with "cloudy") is a small mole, and its name is the Scots word for one, the way Snib is the Scots word for a door catch. Snib keeps each agent in a sealed box; Mowdie digs under the box, down into the kernel, and switches on its headlamp to see where the time really goes: CPU, each syscall, page faults, the run queue, disk and DNS. Whenever a task sat asleep, Mowdie follows the tunnel back to the task that woke it, hop by hop, from the end of the run to its start, so the pieces add up to exactly the time on the clock. It digs the same way under runc, crun and gVisor, brings back a timeline of every sandbox it passed, and touches nothing inside the box.

## Palette

Ten colors and transparent. Ink, Pink, Gold and Gold shade are the same hex values as Snib's, so the two sit together as one family. The fur is terracotta, the color of the clay Mowdie digs through: warm where Snib is cool purple.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#2a1f45` | Ink | The 1 px outline of the body, headlamp, paws and feet. Eyes, smile, and the lines between the claws. Same as Snib. |
| `h` | `#fff1e0` | Highlight | Headlamp lens, the glint on the top-left of the head, eye catchlights, nose glint, claws. |
| `t` | `#eda783` | Light fur | Lit top-left of the head, left rim of the body, muzzle around the nose. |
| `f` | `#cc7552` | Fur | The body. |
| `s` | `#9e4f45` | Shade | Right side of the body, the band above the bottom rim. |
| `d` | `#723949` | Deep shade | Bottom rim and lower right edge. The headlamp strap. |
| `p` | `#ff8fb8` | Pink | Nose, cheeks, the lit paw, the lit corner of each foot. Same as Snib's blush. |
| `P` | `#e0739a` | Pink shade | Shaded paw and paw edges, underside of the nose, feet. |
| `g` | `#ffcc4d` | Gold | Headlamp housing. Same as Snib's padlock. |
| `G` | `#e0902f` | Gold shade | Lower band and right column of the headlamp housing. Same as Snib's gold shade. |
| `.` | transparent | | Background. |

Light comes from the top-left: the top-left of the head and the left rim are lit, the right side and the bottom are in shade, and the raised left paw is lighter than the right one.

## Design notes

- A mole, because a mole is also the word for an insider who reports what really happens. That is what an eBPF probe is.
- The headlamp sits on a strap across the forehead, not on a hard hat, so Mowdie is its own character and not a cartoon miner.
- Mowdie waves with its lit paw. The long cream claws are its tools, and they are what make the silhouette read as a mole.
- No ears, no teeth and no blue, so it does not read as a gopher.
- The 16 × 16 grid is drawn on its own, not shrunk. The headlamp is bigger there, because at 16 px the lamp is what identifies Mowdie. The paws are left out, and the face, smile and feet stay.

## Files

| File | What it is |
|---|---|
| `grid32.json` | The 32 × 32 master, with 1 px of empty space on every side. |
| `grid32.png`, `grid32.svg` | The master at 16x (512 px), and as an SVG. |
| `grid32-1x.png`, `grid32-1x.svg` | The master at real size. |
| `grid16.json` | The 16 × 16 favicon, redrawn. |
| `grid16.png`, `grid16.svg`, `grid16-1x.png`, `grid16-1x.svg` | The favicon at 16x and at real size. |
| `silhouette32.png`, `silhouette32.svg` | The master in solid black at 8x, for the silhouette check. |
| `work/` | Drafts and scratch scripts from the design rounds. |
