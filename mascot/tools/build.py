#!/usr/bin/env python3
"""Rebuild every file of Whit, the sandbox-trace mascot, from src/, then check every output. Stdlib only.

Run: python3 -I tools/build.py   (from any folder: every path is relative to this file)

Reads   src/grid32.json (the 32x32 master) and src/grid16.json (the 16x16 favicon master).
Writes  sandbox-trace-mascot.png (16x, 512 px) and sandbox-trace-mascot.svg
        icons/favicon-16.png (16 grid, 1x), icons/favicon-32.png (32 grid, 1x), icons/icon-64/128/256.png (2x/4x/8x)
        src/banner.json and banner.png (160x40 grid at 8x, 1280x320, transparent rounded corners)
        src/social-preview.json and social-preview.png (160x80 grid at 8x, 1280x640, fully opaque)
        review/sheet.png (1x: the mascot at 1x, 2x, 4x and the favicons at 1x, 4x, on white and on GitHub dark)
Checks  the masters (size, palette, empty border, closed outline). Then it decodes every PNG and compares it,
        pixel by pixel, with its grid, and checks that the banner, social preview and sheet hold the mascot exactly.
It stops with "build.py: FAIL: ..." and exit code 1 on the first failed check. Two runs write the same bytes.
"""
import importlib.util, json, os, re, struct, sys, zlib

M = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the mascot/ folder
sys.dont_write_bytecode = True  # importing px.py must not leave tools/__pycache__ in the kit
_spec = importlib.util.spec_from_file_location("px", os.path.join(M, "tools", "px.py"))
px = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(px)
SCALE = 8  # banner and social preview: every art pixel is 8x8 screen pixels, the mascot included
REVIEW = {"W": "#ffffff", "K": "#0d1117"}  # the two pages in review/sheet.png: white and GitHub dark


def path(*p): return os.path.join(M, *p)


def need(ok, msg):
    if not ok: sys.exit(f"build.py: FAIL: {msg}")


def load(name): return json.load(open(path("src", name)))


def save(name, pal, cv):
    rows = ["".join(r) for r in cv]
    with open(path("src", name), "w") as f: f.write(json.dumps({"palette": pal, "rows": rows}, indent=1) + "\n")
    return rows


# ---- masters -------------------------------------------------------------------------------------------
G32, G16 = load("grid32.json"), load("grid16.json")
PAL, R32, R16 = G32["palette"], G32["rows"], G16["rows"]
need(G16["palette"] == PAL, "grid16.json and grid32.json must have the same palette")
need(PAL.get(".") == "transparent", "the key '.' must be transparent")
need(len([v for v in PAL.values() if v != "transparent"]) <= 10, "the palette has more than 10 colors")
need(all(re.fullmatch(r"#[0-9a-f]{6}", v) for v in PAL.values() if v != "transparent"), "colors must be #rrggbb")
need(not set(REVIEW) & set(PAL), "the review page keys W and K must not be palette keys")
for name, rows, n in (("grid32", R32, 32), ("grid16", R16, 16)):
    need(len(rows) == n and all(len(r) == n for r in rows), f"{name} must be {n}x{n}")
    need(all(c in PAL for r in rows for c in r), f"{name} uses a key that is not in the palette")
need((R32[0] + R32[-1]).strip(".") == "" and all(r[0] == r[-1] == "." for r in R32),
     "grid32 needs 1 empty pixel on every side")
N4 = ((1, 0), (-1, 0), (0, 1), (0, -1))
_at = lambda x, y: R32[y][x] if 0 <= x < 32 and 0 <= y < 32 else "."
_open = [(x, y) for y in range(32) for x in range(32)
         if R32[y][x] not in ".o" and any(_at(x + dx, y + dy) == "." for dx, dy in N4)]
need(not _open, f"grid32: the Ink outline is open at (x, y) {_open}")
_xs = [x for r in R32 for x, c in enumerate(r) if c != "."]
_ys = [y for y, r in enumerate(R32) if r.strip(".")]
AX, AY = min(_xs), min(_ys)  # the art box: the mascot without its empty margin
ART = [r[AX:max(_xs) + 1] for r in R32[AY:max(_ys) + 1]]
AW, AH = len(ART[0]), len(ART)

# ---- pixel letters ---------------------------------------------------------------------------------------
# wordmark: x-height 10, ascenders 3, 2 px stems and bars; (top row relative to the x-height top, rows)
_XH = lambda *r: (0, list(r))
WORD = {
    "s": _XH(".#####", "######", "##....", "##....", "#####.", ".#####", "....##", "....##", "######", "#####."),
    "a": _XH(".####.", "######", "....##", "....##", ".#####", "######", "##..##", "##..##", "######", ".#####"),
    "n": _XH("#####.", "######", "##..##", "##..##", "##..##", "##..##", "##..##", "##..##", "##..##", "##..##"),
    "o": _XH(".####.", "######", "##..##", "##..##", "##..##", "##..##", "##..##", "##..##", "######", ".####."),
    "x": _XH("##..##", "##..##", ".####.", ".####.", "..##..", "..##..", ".####.", ".####.", "##..##", "##..##"),
    "r": _XH("#####.", "######", "##..##", "##....", "##....", "##....", "##....", "##....", "##....", "##...."),
    "c": _XH(".#####", "######", "##....", "##....", "##....", "##....", "##....", "##....", "######", ".#####"),
    "e": _XH(".####.", "######", "##..##", "##..##", "######", "######", "##....", "##....", "######", ".#####"),
    "d": (-3, ["....##", "....##", "....##", ".#####", "######", "##..##", "##..##", "##..##", "##..##", "##..##",
               "##..##", "######", ".#####"]),
    "b": (-3, ["##....", "##....", "##....", "#####.", "######", "##..##", "##..##", "##..##", "##..##", "##..##",
               "##..##", "######", "#####."]),
    "t": (-3, [".##..", ".##..", ".##..", "#####", "#####", ".##..", ".##..", ".##..", ".##..", ".##..", ".##..",
               ".####", "..###"]),
    "-": (4, ["####", "####"]),
}
LETTER_GAP = 3  # between letter bodies: outline, 1 px of card, outline
# tagline: 3x5 capitals (M and W 5 wide, N 4 wide), the glyphs of Snib's banner plus B, W and X
TINY = {
    "A": [".#.", "#.#", "###", "#.#", "#.#"], "B": ["##.", "#.#", "##.", "#.#", "##."], "D": ["##.", "#.#", "#.#", "#.#", "##."],
    "E": ["###", "#..", "##.", "#..", "###"], "G": [".##", "#..", "#.#", "#.#", ".##"], "H": ["#.#", "#.#", "###", "#.#", "#.#"],
    "I": ["###", ".#.", ".#.", ".#.", "###"], "M": ["#...#", "##.##", "#.#.#", "#...#", "#...#"],
    "N": ["#..#", "##.#", "#.##", "#..#", "#..#"], "O": [".#.", "#.#", "#.#", "#.#", ".#."], "R": ["##.", "#.#", "##.", "#.#", "#.#"],
    "S": [".##", "#..", ".#.", "..#", "##."], "T": ["###", ".#.", ".#.", ".#.", ".#."],
    "W": ["#...#", "#...#", "#.#.#", "##.##", "#...#"], "X": ["#.#", "#.#", ".#.", "#.#", "#.#"], " ": [".", ".", ".", ".", "."],
}
TAGLINE = "WHERE SANDBOX TIME GOES"


def fill_holes(pix):
    xs, ys = [x for x, _ in pix], [y for _, y in pix]
    x0, x1, y0, y1 = min(xs) - 1, max(xs) + 1, min(ys) - 1, max(ys) + 1
    outside, todo = set(), [(x0, y0)]
    while todo:
        p = todo.pop()
        if p in outside or p in pix or not (x0 <= p[0] <= x1 and y0 <= p[1] <= y1): continue
        outside.add(p)
        todo += [(p[0] + dx, p[1] + dy) for dx, dy in N4]
    return {(x, y) for x in range(x0, x1 + 1) for y in range(y0, y1 + 1)} - outside


def norm(d):
    x0, y0 = min(x for x, _ in d), min(y for _, y in d)
    return {(x - x0, y - y0): c for (x, y), c in d.items()}


def size(d): return max(x for x, _ in d) + 1, max(y for _, y in d) + 1


def wordmark(word):
    """Teal letters drawn like the mascot: Body fill, lit top edges, Ink outline and counters, a Light drop shadow."""
    letters, x = [], 0
    for ch in word:
        top, rows = WORD[ch]
        letters.append({(x + i, top + j) for j, r in enumerate(rows) for i, c in enumerate(r) if c == "#"})
        x += len(rows[0]) + LETTER_GAP
    body = set().union(*letters)
    solid = set().union(*map(fill_holes, letters))
    edge = {(x + dx, y + dy) for x, y in solid for dx, dy in N4} - solid  # 4-neighbour ring: corners stay cut
    out = {(x + 1, y + 1): "t" for x, y in solid | edge}  # light comes from the top-left
    out.update({p: "o" for p in edge | (solid - body)})
    out.update({(x, y): "f" if (x, y - 1) in solid else "t" for x, y in body})
    return norm(out)


def tiny(s, key):
    out, x = {}, 0
    for ch in s:
        rows = TINY[ch]
        out.update({(x + i, j): key for j, r in enumerate(rows) for i, c in enumerate(r) if c == "#"})
        x += len(rows[0]) + 1
    return out


WM, TAG = wordmark("sandbox-trace"), tiny(TAGLINE, "d")  # Deep shade: 6.2:1 on the card, Shade is only 3.5:1
WW, WH = size(WM)
TW, TH = size(TAG)
GAP = 9  # mascot to wordmark, as in Snib's banner


def canvas(w, h, key): return [[key] * w for _ in range(h)]


def put(cv, d, ox, oy):
    for (x, y), c in d.items():
        need(0 <= oy + y < len(cv) and 0 <= ox + x < len(cv[0]) and cv[oy + y][ox + x] in "ht",
             f"lettering overlaps the art or leaves the canvas at {(ox + x, oy + y)}")
        cv[oy + y][ox + x] = c


def mascot(cv, x, y):
    """The art box at (x, y), with a Light ground shadow one row under the feet, nudged right (light from the top-left)."""
    feet = [i for i, c in enumerate(ART[-1]) if c != "."]
    for i in range(min(feet), max(feet) + 4): cv[y + AH][x + i] = "t"
    for j, r in enumerate(ART):
        for i, c in enumerate(r):
            if c != ".": cv[y + j][x + i] = c
    return x, y


def banner():
    W, H = 160, 40
    cv = canvas(W, H, "h")
    x, y = (W - (AW + GAP + max(WW, TW))) // 2, (H - (AH + 1)) // 2
    need(x >= 4, f"banner: the clear space left of the mascot is {x} px, want 4")
    placed = mascot(cv, x, y)
    by = y + (AH + 1 - (WH + 4 + TH)) // 2  # wordmark and tagline block centred on the mascot
    put(cv, WM, x + AW + GAP, by)
    put(cv, TAG, x + AW + GAP, by + WH + 4)
    for cx, cy in ((0, 0), (1, 0), (0, 1)):  # 2 px rounded corners, transparent
        for X, Y in ((cx, cy), (W - 1 - cx, cy), (cx, H - 1 - cy), (W - 1 - cx, H - 1 - cy)): cv[Y][X] = "."
    return cv, placed


def social():
    """Stacked: the mascot, the wordmark and the tagline, centred. 'sandbox-trace' is too long to sit beside the
    mascot inside the frame. The frame is 5 art px (40 screen px) in, so it survives the side crop of 1.91:1 cards."""
    W, H, i = 160, 80, 5
    cv = canvas(W, H, "h")
    y = (H - (AH + 1 + 4 + WH + 5 + TH)) // 2
    placed = mascot(cv, (W - AW) // 2, y)
    put(cv, WM, (W - WW) // 2, y + AH + 1 + 4)
    put(cv, TAG, (W - TW) // 2, y + AH + 1 + 4 + WH + 5)
    need(y > i + 3 and y + AH + 1 + 4 + WH + 5 + TH < H - i - 3, "social preview: the art touches the frame")
    for X in range(i + 2, W - i - 2): cv[i][X] = cv[H - 1 - i][X] = "t"
    for Y in range(i + 2, H - i - 2): cv[Y][i] = cv[Y][W - 1 - i] = "t"
    for X, Y in ((i + 1, i + 1), (W - 2 - i, i + 1), (i + 1, H - 2 - i), (W - 2 - i, H - 2 - i)): cv[Y][X] = "t"
    return cv, placed


SHEET = [("grid32", R32, 1), ("grid32", R32, 2), ("grid32", R32, 4), None,
         ("favicon-16", R16, 1), ("favicon-16", R16, 4), None, ("favicon-32", R32, 1), ("favicon-32", R32, 4)]


def sheet():
    """Two bands, white and GitHub dark. In each: the mascot at 1x, 2x, 4x, then each favicon at 1x and 4x."""
    pad, band = 8, max(len(r) * s for _, r, s in filter(None, SHEET)) + 16
    W = pad + sum(len(it[1][0]) * it[2] + pad if it else pad for it in SHEET)
    cv, boxes = [], []
    for bg in REVIEW:
        cv += canvas(W, band, bg)
        x = pad
        for it in SHEET:
            if it is None: x += pad; continue
            _, rows, s = it
            ox, oy = x, len(cv) - band + pad
            for y in range(len(rows) * s):
                for i in range(len(rows[0]) * s):
                    c = rows[y // s][i // s]
                    cv[oy + y][ox + i] = bg if c == "." else c
            boxes.append((rows, s, ox, oy, bg))
            x += len(rows[0]) * s + pad
    return cv, boxes


# ---- PNG check ---------------------------------------------------------------------------------------------
def rgba(v): return bytes((0, 0, 0, 0)) if v == "transparent" else bytes(int(v[i:i + 2], 16) for i in (1, 3, 5)) + b"\xff"


def read_png(rel):
    """px.py output only: 8-bit RGBA, no interlace, filter 0 on every row."""
    d = open(path(rel), "rb").read()
    need(d[:8] == b"\x89PNG\r\n\x1a\n", f"{rel}: not a PNG")
    w, h, depth, ctype, _, _, lace = struct.unpack(">IIBBBBB", d[16:29])
    need((depth, ctype, lace) == (8, 6, 0), f"{rel}: want 8-bit RGBA, not interlaced")
    idat, i = b"", 8
    while i < len(d):
        n = struct.unpack(">I", d[i:i + 4])[0]
        if d[i + 4:i + 8] == b"IDAT": idat += d[i + 8:i + 8 + n]
        i += 12 + n
    raw, st = zlib.decompress(idat), 4 * w + 1
    need(len(raw) == st * h and all(raw[y * st] == 0 for y in range(h)), f"{rel}: want filter 0 on every row")
    return w, h, [raw[y * st + 1:(y + 1) * st] for y in range(h)]


def check_png(rel, pal, rows, scale, opaque=False):
    w, h, lines = read_png(rel)
    need((w, h) == (len(rows[0]) * scale, len(rows) * scale), f"{rel}: {w}x{h}, want {len(rows[0]) * scale}x{len(rows) * scale}")
    allowed = {rgba(v) for v in pal.values()}
    seen = {ln[i:i + 4] for ln in lines for i in range(0, len(ln), 4)}
    need(seen <= allowed, f"{rel}: {len(seen - allowed)} colors are not in the palette")
    need(not opaque or all(c[3] == 255 for c in seen), f"{rel}: must be fully opaque")
    for y, ln in enumerate(lines):
        need(ln == b"".join(rgba(pal[c]) * scale for c in rows[y // scale]), f"{rel}: row {y} differs from its grid")
    return w, h


def holds_mascot(name, cv, x, y):
    """Every pixel of the mascot's art box is on the canvas at (x, y), unchanged."""
    bad = [(x + i, y + j) for j, r in enumerate(ART) for i, c in enumerate(r) if c != "." and cv[y + j][x + i] != c]
    need(not bad, f"{name}: mascot pixels differ at {bad[:5]}")


# ---- build ---------------------------------------------------------------------------------------------------
for d in ("icons", "review", "src"): os.makedirs(path(d), exist_ok=True)
made = []
px.png(path("sandbox-trace-mascot.png"), PAL, R32, 16)
px.svg(path("sandbox-trace-mascot.svg"), PAL, [R32], 400)
made.append(("sandbox-trace-mascot.png", *check_png("sandbox-trace-mascot.png", PAL, R32, 16)))
svg = open(path("sandbox-trace-mascot.svg")).read()
need(svg.startswith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" shape-rendering="crispEdges">'),
     "sandbox-trace-mascot.svg: want a 32x32 viewBox with crisp edges")
_inv, _cv = {v: k for k, v in PAL.items() if v != "transparent"}, canvas(32, 32, ".")
_rects = re.findall(r'<rect x="(\d+)" y="(\d+)" width="(\d+)" height="1" fill="(#[0-9a-f]{6})"/>', svg)
need(len(_rects) == svg.count("<rect"), "sandbox-trace-mascot.svg: a rect has an unexpected form")
for rx, ry, rw, fill in _rects:
    need(fill in _inv, f"sandbox-trace-mascot.svg: {fill} is not in the palette")
    for i in range(int(rw)): _cv[int(ry)][int(rx) + i] = _inv[fill]
need(["".join(r) for r in _cv] == R32, "sandbox-trace-mascot.svg: its rects differ from grid32")
made.append(("sandbox-trace-mascot.svg", 32, 32))
for rel, rows, s in (("icons/favicon-16.png", R16, 1), ("icons/favicon-32.png", R32, 1),
                     ("icons/icon-64.png", R32, 2), ("icons/icon-128.png", R32, 4), ("icons/icon-256.png", R32, 8)):
    px.png(path(rel), PAL, rows, s)
    made.append((rel, *check_png(rel, PAL, rows, s)))

cv, (bx, by) = banner()
holds_mascot("banner", cv, bx, by)
rows = save("banner.json", PAL, cv)
need(rows[0][0] == "." and rows[0][2] == "h" and "." not in "".join(rows[3:-3]), "banner: want only the corners transparent")
px.png(path("banner.png"), PAL, rows, SCALE)
made.append(("banner.png", *check_png("banner.png", PAL, rows, SCALE)))

cv, (sx, sy) = social()
holds_mascot("social preview", cv, sx, sy)
rows = save("social-preview.json", PAL, cv)
px.png(path("social-preview.png"), PAL, rows, SCALE)
made.append(("social-preview.png", *check_png("social-preview.png", PAL, rows, SCALE, opaque=True)))

cv, boxes = sheet()
for grid, s, ox, oy, bg in boxes:  # every copy, scaled, with its page color where the grid is transparent
    bad = [(ox + i, oy + j) for j in range(len(grid) * s) for i in range(len(grid[0]) * s)
           if cv[oy + j][ox + i] != (bg if grid[j // s][i // s] == "." else grid[j // s][i // s])]
    need(not bad, f"review/sheet.png: the {s}x copy differs at {bad[:5]}")
SPAL = {**PAL, **REVIEW}
rows = ["".join(r) for r in cv]
px.png(path("review/sheet.png"), SPAL, rows, 1)
made.append(("review/sheet.png", *check_png("review/sheet.png", SPAL, rows, 1, opaque=True)))

print(f"ok: {len(made)} files, every pixel checked against its grid")
for rel, w, h in made: print(f"  {rel:28} {w}x{h}")
print(f"  banner: mascot at ({bx},{by}), wordmark {WW}x{WH}, tagline {TW}x{TH}; social preview: mascot at ({sx},{sy})")
