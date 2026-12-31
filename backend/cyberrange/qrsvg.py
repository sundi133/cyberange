"""Minimal, dependency-free QR Code generator that renders to SVG.

Written so the MFA enrolment URI can be shown as a scannable QR in an
air-gapped deployment (no third-party `qrcode`/`Pillow`, no CDN). Scope is
deliberately bounded to what TOTP enrolment needs:

  * **byte mode** (8-bit), which is what an otpauth:// URI is,
  * **error-correction level L**, versions **1-10** (up to 271 bytes - far more
    than any otpauth URI),
  * full mask-pattern selection and block interleaving per ISO/IEC 18004.

The hard, standards-defined pieces (Reed-Solomon over GF(256), format- and
version-information BCH) are pinned by published test vectors in
`backend/tests/test_qrsvg.py`.

Public API:
    svg = qr_svg("otpauth://...")          # -> <svg> string
    matrix = encode("otpauth://...")        # -> list[list[int]] of 0/1 modules
"""

from __future__ import annotations

# --------------------------------------------------------------- GF(256) ------
_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D  # primitive polynomial
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        new = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            new[j] ^= _gf_mul(coef, 1)
            new[j + 1] ^= _gf_mul(coef, _EXP[i])
        poly = new
    return poly


def rs_encode(data: list[int], ec_len: int) -> list[int]:
    """Reed-Solomon error-correction codewords for `data`."""
    gen = _rs_generator(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j, g in enumerate(gen):
                res[i + j] ^= _gf_mul(g, coef)
    return res[len(data):]


# ------------------------------------------------- version / block tables -----
# ECC level L only. (num_blocks, data_codewords_per_block) groups, + ec per block.
_EC_L = {
    1: (7, [(1, 19)]),
    2: (10, [(1, 34)]),
    3: (15, [(1, 55)]),
    4: (20, [(1, 80)]),
    5: (26, [(1, 108)]),
    6: (18, [(2, 68)]),
    7: (20, [(2, 78)]),
    8: (24, [(2, 97)]),
    9: (30, [(2, 116)]),
    10: (18, [(2, 68), (2, 69)]),
}

_ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}

# Remainder bits appended after the final codeword, per version.
_REMAINDER = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}

_VERSION_INFO = {7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3}


def _data_codewords(version: int) -> int:
    _, groups = _EC_L[version]
    return sum(n * d for n, d in groups)


def _capacity_bytes(version: int) -> int:
    cc = 8 if version <= 9 else 16
    return (_data_codewords(version) * 8 - 4 - cc) // 8


def _pick_version(nbytes: int) -> int:
    for v in range(1, 11):
        if nbytes <= _capacity_bytes(v):
            return v
    raise ValueError(f"data too long for QR versions 1-10: {nbytes} bytes")


# ------------------------------------------------------- bitstream / codewords -
def _byte_segment_bits(data: bytes, version: int) -> list[int]:
    bits = [0, 1, 0, 0]  # byte mode indicator
    cc_len = 8 if version <= 9 else 16
    bits += [(len(data) >> i) & 1 for i in range(cc_len - 1, -1, -1)]
    for b in data:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    return bits


def _bits_to_codewords(bits: list[int], version: int) -> list[int]:
    cap = _data_codewords(version) * 8
    bits = list(bits)
    # terminator (up to 4 zero bits)
    bits += [0] * min(4, cap - len(bits))
    # pad to byte boundary
    if len(bits) % 8:
        bits += [0] * (8 - len(bits) % 8)
    # pad bytes
    pads = [0xEC, 0x11]
    i = 0
    while len(bits) < cap:
        b = pads[i % 2]
        bits += [(b >> k) & 1 for k in range(7, -1, -1)]
        i += 1
    cws = []
    for j in range(0, len(bits), 8):
        cws.append(int("".join(str(x) for x in bits[j:j + 8]), 2))
    return cws


def _assemble_codewords(data_cws: list[int], version: int) -> list[int]:
    ec_len, groups = _EC_L[version]
    blocks = []
    pos = 0
    for n, d in groups:
        for _ in range(n):
            chunk = data_cws[pos:pos + d]
            pos += d
            blocks.append((chunk, rs_encode(chunk, ec_len)))
    # interleave data, then interleave EC
    out = []
    maxd = max(len(d) for d, _ in blocks)
    for i in range(maxd):
        for d, _ in blocks:
            if i < len(d):
                out.append(d[i])
    maxe = max(len(e) for _, e in blocks)
    for i in range(maxe):
        for _, e in blocks:
            if i < len(e):
                out.append(e[i])
    return out


# --------------------------------------------------------- matrix / patterns --
def _new_matrix(size: int):
    return [[None] * size for _ in range(size)], [[False] * size for _ in range(size)]


def _place_finder(m, fn, r, c):
    for dr in range(-1, 8):
        for dc in range(-1, 8):
            rr, cc = r + dr, c + dc
            if 0 <= rr < len(m) and 0 <= cc < len(m):
                edge = dr in (-1, 7) or dc in (-1, 7)
                ring = dr in (0, 6) or dc in (0, 6)
                core = 2 <= dr <= 4 and 2 <= dc <= 4
                m[rr][cc] = 0 if edge else (1 if (ring or core) else 0)
                fn[rr][cc] = True


def _place_alignment(m, fn, version):
    centers = _ALIGN[version]
    size = len(m)
    for r in centers:
        for c in centers:
            # skip the three finder corners
            if (r <= 7 and c <= 7) or (r <= 7 and c >= size - 8) or (r >= size - 8 and c <= 7):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    ring = max(abs(dr), abs(dc))
                    m[r + dr][c + dc] = 1 if ring in (0, 2) else 0
                    fn[r + dr][c + dc] = True


def _place_timing(m, fn):
    size = len(m)
    for i in range(8, size - 8):
        v = 1 if i % 2 == 0 else 0
        if not fn[6][i]:
            m[6][i] = v
            fn[6][i] = True
        if not fn[i][6]:
            m[i][6] = v
            fn[i][6] = True


def _reserve_format(fn):
    size = len(fn)
    for i in range(9):
        fn[8][i] = True
        fn[i][8] = True
    for i in range(8):
        fn[8][size - 1 - i] = True
        fn[size - 1 - i][8] = True


def _reserve_version(fn, version):
    if version < 7:
        return
    size = len(fn)
    for i in range(6):
        for j in range(3):
            fn[i][size - 11 + j] = True
            fn[size - 11 + j][i] = True


# ------------------------------------------------------- format/version bits ---
def _bch(data: int, gen: int, bits: int) -> int:
    d = data << (bits)
    g_bitlen = gen.bit_length()
    while d.bit_length() > bits:
        d ^= gen << (d.bit_length() - g_bitlen)
    return d


def format_bits(mask: int, ec_level: int = 0b01) -> list[int]:
    """15 format-information bits for (ec_level, mask). ec_level L=01."""
    data = (ec_level << 3) | mask
    rem = _bch(data, 0b10100110111, 10)
    full = ((data << 10) | rem) ^ 0b101010000010010
    return [(full >> i) & 1 for i in range(14, -1, -1)]


def _place_format(m, mask, ec_level=0b01):
    size = len(m)
    bits = format_bits(mask, ec_level)
    # around top-left
    coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
               (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    for bit, (r, c) in zip(bits, coords1):
        m[r][c] = bit
    # top-right and bottom-left copy
    coords2 = [(size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
               (size - 5, 8), (size - 6, 8), (size - 7, 8),
               (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
               (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1)]
    for bit, (r, c) in zip(bits, coords2):
        m[r][c] = bit
    m[size - 8][8] = 1  # dark module


def _place_version(m, version):
    if version < 7:
        return
    size = len(m)
    val = _VERSION_INFO[version]
    bits = [(val >> i) & 1 for i in range(17, -1, -1)]
    bits = bits[::-1]
    k = 0
    for i in range(6):
        for j in range(3):
            m[i][size - 11 + j] = bits[k]
            m[size - 11 + j][i] = bits[k]
            k += 1


# ------------------------------------------------------------- data placement --
def _place_data(m, fn, codewords, version):
    size = len(m)
    bits = []
    for cw in codewords:
        bits += [(cw >> i) & 1 for i in range(7, -1, -1)]
    bits += [0] * _REMAINDER[version]
    idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1  # skip the vertical timing column
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not fn[r][c]:
                    bit = bits[idx] if idx < len(bits) else 0
                    idx += 1
                    m[r][c] = bit
        upward = not upward
        col -= 2


# --------------------------------------------------------------- masking -------
def _mask_fn(mask):
    return [
        lambda r, c: (r + c) % 2 == 0,
        lambda r, c: r % 2 == 0,
        lambda r, c: c % 3 == 0,
        lambda r, c: (r + c) % 3 == 0,
        lambda r, c: (r // 2 + c // 3) % 2 == 0,
        lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
        lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
        lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
    ][mask]


def _apply_mask(m, fn, mask):
    cond = _mask_fn(mask)
    out = [row[:] for row in m]
    for r in range(len(m)):
        for c in range(len(m)):
            if not fn[r][c] and cond(r, c):
                out[r][c] ^= 1
    return out


def _penalty(m):
    size = len(m)
    score = 0
    # rule 1: runs of 5+ same color in row/col
    for line in list(m) + [list(col) for col in zip(*m)]:
        run = 1
        for i in range(1, size):
            if line[i] == line[i - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            if m[r][c] == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                score += 3
    # rule 3: finder-like patterns
    pat1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0]
    pat2 = pat1[::-1]
    for line in list(m) + [list(col) for col in zip(*m)]:
        for i in range(size - 10):
            seg = line[i:i + 11]
            if seg == pat1 or seg == pat2:
                score += 40
    # rule 4: dark/light balance
    dark = sum(sum(row) for row in m)
    pct = dark * 100 // (size * size)
    score += (abs(pct - 50) // 5) * 10
    return score


# ----------------------------------------------------------------- encode ------
def encode(text: str, ec_level: int = 0b01) -> list[list[int]]:
    """Return the final QR module matrix (list of rows of 0/1), mask chosen."""
    data = text.encode("utf-8")
    version = _pick_version(len(data))
    size = 17 + 4 * version
    seg = _byte_segment_bits(data, version)
    data_cws = _bits_to_codewords(seg, version)
    codewords = _assemble_codewords(data_cws, version)

    base_m, fn = _new_matrix(size)
    _place_finder(base_m, fn, 0, 0)
    _place_finder(base_m, fn, 0, size - 7)
    _place_finder(base_m, fn, size - 7, 0)
    _place_alignment(base_m, fn, version)
    _place_timing(base_m, fn)
    _reserve_format(fn)
    _reserve_version(fn, version)
    _place_data(base_m, fn, codewords, version)

    best, best_score = None, None
    for mask in range(8):
        cand = _apply_mask(base_m, fn, mask)
        _place_format(cand, mask, ec_level)
        _place_version(cand, version)
        s = _penalty(cand)
        if best_score is None or s < best_score:
            best, best_score = cand, s
    return best


# ------------------------------------------------------------------- SVG --------
def qr_svg(text: str, *, quiet: int = 4, scale: int = 6,
           dark: str = "#0f172a", light: str = "#ffffff") -> str:
    """Render `text` as a QR code SVG string."""
    m = encode(text)
    n = len(m)
    dim = (n + 2 * quiet) * scale
    rects = []
    for r in range(n):
        for c in range(n):
            if m[r][c]:
                x = (c + quiet) * scale
                y = (r + quiet) * scale
                rects.append(f'<rect x="{x}" y="{y}" width="{scale}" height="{scale}"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" '
        f'viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges" role="img" '
        f'aria-label="QR code">'
        f'<rect width="{dim}" height="{dim}" fill="{light}"/>'
        f'<g fill="{dark}">{"".join(rects)}</g></svg>'
    )
