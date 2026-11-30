"""A preceding stack displacement must not swallow the collection mask seed."""
import json
from pathlib import Path
import struct
import unittest

import capstone
import mv2ctl as ctl
import mv2flow as flow
import test_win_decoded_160 as windows


class CollectionSeedOverlapTests(unittest.TestCase):
    def case(self):
        _, data = windows.WindowsDecoded160Tests().case()
        data[0x2200:0x2800] = b'\xcc' * 0x600
        meta = json.loads((Path(__file__).parent / 'fixtures' /
            'chrome-testing-win64-canary-160.0.8191.0-collection.json').read_text())
        code = bytes.fromhex(meta['hex'])
        off = 0x2200
        data[off:off + len(code)] = code
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        head = list(cs.disasm(bytes(data[off:off + 40]), off, count=4))
        branch = head[-1].address + head[-1].size
        detail = ctl.decode_jump(data, branch)[0]
        tail = list(cs.disasm(bytes(data[detail:detail + 200]), detail, count=23))
        call = tail[18]
        self.assertEqual(call.mnemonic, 'call')
        struct.pack_into('<i', data, call.address + 1, 0x200 - call.address - 5)
        return data, off + meta['mask_offset'], branch

    def proofs(self, data):
        return flow.startup_collection_blocks(data, ctl.parse_exec_segments(data), set(), ctl.decode_jump)

    def test_real_8191_collection_completes_full_profile_and_round_trip(self):
        data, seed, branch = self.case()
        self.assertEqual(data[seed - 1], 0x48)
        proof, = self.proofs(data)
        self.assertEqual(proof.entry, seed)
        self.assertEqual(proof.branch, branch)
        helper = windows.WindowsDecoded160Tests()
        sites, state, _ = helper.analyze(data)
        self.assertEqual(state, 'original')
        pending = ctl.pending_patch_sites(sites)
        self.assertEqual(len(pending), 9)
        for site in pending:
            data[site.jpos:site.jpos + len(site.new)] = site.new
        self.assertEqual(helper.analyze(data)[1], 'patched')
        patched, = self.proofs(data)
        self.assertEqual(patched.state, 'patched')
        self.assertEqual(patched.original, proof.original)

    def test_all_rex_like_displacements_and_patched_forms_have_one_proof(self):
        for displacement in range(0x40, 0x50):
            data, seed, branch = self.case()
            data[seed - 1] = displacement
            with self.subTest(displacement=hex(displacement)):
                proof, = self.proofs(data)
                self.assertEqual(proof.branch, branch)
                data[branch:branch + len(proof.replacement)] = proof.replacement
                patched, = self.proofs(data)
                self.assertEqual(patched.state, 'patched')
                self.assertEqual(patched.original, proof.original)

    def test_bad_policy_edge_is_still_rejected(self):
        data, _, branch = self.case()
        detail = ctl.decode_jump(data, branch)[0]
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs.detail = True
        policy = list(cs.disasm(bytes(data[detail:detail + 200]), detail, count=23))
        for index in (3, 6, 8, 10, 12, 22):
            broken = bytearray(data)
            broken[policy[index].address + policy[index].imm_offset] ^= 1
            with self.subTest(index=index):
                self.assertFalse(self.proofs(broken))

    def test_known_gate_is_not_emitted_again(self):
        data, _, branch = self.case()
        self.assertFalse(flow.startup_collection_blocks(
            data, ctl.parse_exec_segments(data), {branch}, ctl.decode_jump))
