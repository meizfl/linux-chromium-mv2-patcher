import struct
import tempfile
import unittest
from pathlib import Path

import mv2wayland


# Wayland initializer instruction window from Chromium 161.
INITIALIZER = bytes.fromhex(
    '55 48 89 e5 80 3d 00000000 00 74 37 80 3d 00000000 00 75 25'
    ' b0 01 88 05 00000000 88 05 00000000 c7 05 00000000 01000001'
    ' c6 05 00000000 00 88 05 00000000 48 8d 05 00000000 5d c3'
    ' 48 8d 3d 00000000 e8 00000000 85 c0 74 b9'
)


SNAPSHOT_INITIALIZER = bytes.fromhex(
    '55 48 89 e5 80 3d 00000000 00 74 38 80 3d 00000000 00 75 26'
    ' c6 05 00000000 01 c6 05 00000000 01 c7 05 00000000 01000001'
    ' c6 05 00000000 00 c6 05 00000000 01 48 8d 05 00000000 5d c3'
    ' 48 8d 3d 00000000 e8 00000000 85 c0 74 b8'
)


def elf_fixture(address, positions, supports_field=0x0d, snapshot=False):
    image = bytearray(4096)
    image[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', image, 18, 62)
    struct.pack_into('<Q', image, 32, 64)
    struct.pack_into('<HH', image, 54, 56, 2)
    struct.pack_into('<II6Q', image, 64, 1, 5, 0, address, 0, len(image), len(image), 4096)
    data = address + 0x3000
    struct.pack_into('<II6Q', image, 120, 1, 6, 0, data, 0, 0, 4096, 4096)
    if snapshot:
        initializer = SNAPSHOT_INITIALIZER
        fields = (
            (6, 11, 0x18), (15, 20, 0x20), (24, 29, 0), (31, 36, 0x0f),
            (38, 46, 0x11), (48, 53, supports_field), (55, 60, 0x20),
            (63, 67, 0), (72, 76, 0x18),
        )
    else:
        initializer = INITIALIZER
        fields = (
            (6, 11, 0x18), (15, 20, 0x20), (26, 30, 0), (32, 36, 0x0f),
            (38, 46, 0x11), (48, 53, supports_field), (55, 59, 0x20),
            (62, 66, 0), (71, 75, 0x18),
        )
    for position in positions:
        code = bytearray(initializer)
        for operand, following, field in fields:
            struct.pack_into('<i', code, operand, data + field - (address + position + following))
        image[position:position + len(code)] = code
    return image


class WaylandVulkanTests(unittest.TestCase):
    def test_version_gate(self):
        for version in ('161.0.8209.0', '161.0.8211.1', '161.0.8211.1-2', '162.0.8211.0'):
            self.assertTrue(mv2wayland.eligible(version))
        for version in ('160.0.8209.0', '161.0.8208.99', 'r123'):
            self.assertFalse(mv2wayland.eligible(version))

    def test_relocated_patch_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'chrome'
            for address, position in ((0x10000, 256), (0x90000, 800)):
                image = elf_fixture(address, (position,))
                binary.write_bytes(image)
                self.assertEqual(mv2wayland.apply(binary), 'enabled')
                image[position + 52] = 1
                self.assertEqual(binary.read_bytes(), image)
                self.assertEqual(mv2wayland.apply(binary), 'already enabled')

    def test_snapshot_uses_direct_immediate_stores(self):
        image = elf_fixture(0x90000, (800,), snapshot=True)
        self.assertEqual(mv2wayland.locate(image), 852)
        with self.assertRaisesRegex(ValueError, 'found 0'):
            mv2wayland.locate(elf_fixture(0x90000, (800,), supports_field=0x0e, snapshot=True))

    def test_accepts_reordered_fields(self):
        start = 800
        image = elf_fixture(0x90000, (start,))
        struct.pack_into('<i', image, start + 26, 0x3000 + 0x0f - start - 30)
        struct.pack_into('<i', image, start + 32, 0x3000 - start - 36)
        self.assertEqual(mv2wayland.locate(image), 852)

    def test_rejects_wrong_control_flow(self):
        image = elf_fixture(0x90000, (800,), snapshot=True)
        image[812] += 1
        with self.assertRaisesRegex(ValueError, 'found 0'):
            mv2wayland.locate(image)

    def test_rejects_wrong_field_and_ambiguous_initializer(self):
        with self.assertRaisesRegex(ValueError, 'found 0'):
            mv2wayland.locate(elf_fixture(0x10000, (256,), supports_field=0x0e))
        with self.assertRaisesRegex(ValueError, 'found 2'):
            mv2wayland.locate(elf_fixture(0x10000, (256, 800)))
