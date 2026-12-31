"""QR encoder correctness.

The standards-defined pieces are pinned to published ISO/IEC 18004 vectors
(Reed-Solomon, format information), and a full encode->decode round-trip proves
the placement / masking / interleaving / version-info pipeline is self-consistent
for a single-block (v1) and a multi-block, version-info (v7+) symbol.
"""

import unittest

from cyberrange import qrsvg


class RsAndFormatVectorsTest(unittest.TestCase):
    def test_rs_generator_matches_published(self):
        # The degree-10 generator polynomial's alpha exponents are published.
        gen = qrsvg._rs_generator(10)
        exps = [qrsvg._LOG[c] for c in gen]
        self.assertEqual(exps, [0, 251, 67, 46, 61, 118, 70, 64, 94, 32, 45])

    def test_reed_solomon_published_vector(self):
        # Canonical "HELLO WORLD" version 1-M message, 10 EC codewords.
        data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]
        self.assertEqual(
            qrsvg.rs_encode(data, 10),
            [196, 35, 39, 119, 235, 215, 231, 226, 93, 23])

    def test_format_information_L(self):
        # Published format strings for EC level L (whole table).
        want = {0: 0x77C4, 1: 0x72F3, 2: 0x7DAA, 3: 0x789D,
                4: 0x662F, 5: 0x6318, 6: 0x6C41, 7: 0x6976}
        for mask, value in want.items():
            bits = qrsvg.format_bits(mask, ec_level=0b01)
            self.assertEqual(int("".join(str(b) for b in bits), 2), value,
                             f"mask {mask}")


class CapacityTest(unittest.TestCase):
    def test_byte_capacity_L(self):
        self.assertEqual(qrsvg._capacity_bytes(1), 17)
        self.assertEqual(qrsvg._capacity_bytes(5), 106)
        self.assertEqual(qrsvg._capacity_bytes(10), 271)

    def test_version_selection(self):
        self.assertEqual(qrsvg._pick_version(10), 1)
        self.assertEqual(qrsvg._pick_version(100), 5)
        self.assertEqual(qrsvg._pick_version(192), 8)
        self.assertEqual(qrsvg._pick_version(200), 9)


class StructureTest(unittest.TestCase):
    def test_matrix_shape_and_finders(self):
        m = qrsvg.encode("hello")
        self.assertEqual(len(m), 21)  # version 1
        self.assertTrue(all(len(row) == 21 for row in m))
        self.assertTrue(all(v in (0, 1) for row in m for v in row))
        # finder pattern top-left: dark outer corner, light ring, dark core.
        self.assertEqual(m[0][0], 1)
        self.assertEqual(m[1][1], 0)
        self.assertEqual(m[3][3], 1)

    def test_svg_wraps_and_is_square(self):
        svg = qrsvg.qr_svg("otpauth://totp/x")
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("</svg>", svg)
        self.assertIn('width="', svg)


# --------------------------------------------------------- round-trip decode ---
def _function_map(size, version):
    """Rebuild the function-pattern reservation map the encoder used."""
    m, fn = qrsvg._new_matrix(size)
    qrsvg._place_finder(m, fn, 0, 0)
    qrsvg._place_finder(m, fn, 0, size - 7)
    qrsvg._place_finder(m, fn, size - 7, 0)
    qrsvg._place_alignment(m, fn, version)
    qrsvg._place_timing(m, fn)
    qrsvg._reserve_format(fn)
    qrsvg._reserve_version(fn, version)
    return fn


def _read_codewords(matrix, fn, version):
    size = len(matrix)
    # detect mask from the format area (coords1 order matches the encoder).
    coords1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
               (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    read = [matrix[r][c] for r, c in coords1]
    mask = next(mk for mk in range(8) if qrsvg.format_bits(mk, 0b01) == read)
    cond = qrsvg._mask_fn(mask)
    bits = []
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not fn[r][c]:
                    v = matrix[r][c] ^ (1 if cond(r, c) else 0)
                    bits.append(v)
        upward = not upward
        col -= 2
    cws = []
    for i in range(0, (len(bits) // 8) * 8, 8):
        cws.append(int("".join(str(b) for b in bits[i:i + 8]), 2))
    return cws, mask


def _deinterleave(codewords, version):
    ec_len, groups = qrsvg._EC_L[version]
    sizes = []
    for n, d in groups:
        sizes += [d] * n
    total_data = sum(sizes)
    data_part = codewords[:total_data]
    blocks = [[] for _ in sizes]
    pos = 0
    for i in range(max(sizes)):
        for b, d in enumerate(sizes):
            if i < d:
                blocks[b].append(data_part[pos])
                pos += 1
    return [cw for blk in blocks for cw in blk]


def _decode(text):
    data = text.encode("utf-8")
    version = qrsvg._pick_version(len(data))
    size = 17 + 4 * version
    matrix = qrsvg.encode(text)
    fn = _function_map(size, version)
    cws, _ = _read_codewords(matrix, fn, version)
    data_cws = _deinterleave(cws, version)
    bits = []
    for cw in data_cws:
        bits += [(cw >> i) & 1 for i in range(7, -1, -1)]
    # mode (4) + count + payload
    assert bits[:4] == [0, 1, 0, 0], "byte mode indicator"
    cc = 8 if version <= 9 else 16
    count = int("".join(str(b) for b in bits[4:4 + cc]), 2)
    start = 4 + cc
    out = bytearray()
    for i in range(count):
        byte_bits = bits[start + i * 8:start + i * 8 + 8]
        out.append(int("".join(str(b) for b in byte_bits), 2))
    return out.decode("utf-8")


class RoundTripTest(unittest.TestCase):
    def test_v1_short(self):
        s = "CyberRange"
        self.assertEqual(_decode(s), s)

    def test_otpauth_uri(self):
        s = ("otpauth://totp/CyberRange:alice?secret=JBSWY3DPEHPK3PXP"
             "&issuer=CyberRange&algorithm=SHA1&digits=6&period=30")
        self.assertEqual(_decode(s), s)

    def test_v7_long_multiblock_with_version_info(self):
        s = "x" * 150  # forces version 7 (2 blocks + version information)
        self.assertEqual(qrsvg._pick_version(len(s)), 7)
        self.assertEqual(_decode(s), s)


if __name__ == "__main__":
    unittest.main()
