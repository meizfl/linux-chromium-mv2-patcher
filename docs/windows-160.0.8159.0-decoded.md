# Windows Canary 160.0.8159.0 decoded proofs

The exact official installer was downloaded and checked against Omaha SHA256 metadata. Original DLL: 326225560 bytes. The corresponding fixture records its complete SHA256.

The existing profile initially found six sites: one impact predicate, the main disable policy, startup helper, re-enable helper, scalar predicate, and install gate. The second impact predicate and collection gate changed code generation. A separate inlined Windows re-enable gate also needs patching.

## Verified plan

| File offset | Role | Proof |
| --- | --- | --- |
| `0x136D604` | N6 | Decoded policy and iterator/call edges; reason `0x800000` |
| `0x136DB8F` | N3 | Existing startup helper/epilogue proof |
| `0x179979A` | N2 | Existing MustRemainDisabled false-result proof |
| `0x2BB6FF9` | N4 | Decoded inlined Windows reason-removal path |
| `0x3D48734` | N1 | Existing impact predicate proof |
| `0x3D488B4` | N1 | Decoded impact predicate with different registers |
| `0x9E5D6EE` | N4 | Existing native reason-removal helper proof |
| `0x9E5D835` | V | Existing scalar predicate proof |
| `0xA4CED10` | N5 | Install policy and message resource `0x14A0` |

Both N1 copies remain mandatory. The profile minima were not reduced; the extra N4 gate is independently validated and covered.

## Reusable discovery

- Small impact predicates are validated by operands, two explicit zero-result paths, the property/flag fields, location bound and `0x10A` bitmask, both type exclusions, boolean composition and the common return. Return/type/pointer register liveness is checked. Equivalent XOR encodings are accepted; unproved alternatives remain coverage failures.
- Collection gates validate both iterator-advance paths, the return edge to the next object, all four policy exits, collection-call argument setup, restored iterator/end registers, reset bitmask and associated unsupported-manifest reason store. The intervening loop body is not matched as one fixed byte window.
- Inlined re-enable proofs now check the Windows four-argument insertion ABI in addition to the existing Linux form, while preserving reason-removal and cleanup.

Unknown semantic candidates still do not authorize edits. The new classifiers accept only these complete decoded forms; the normal coverage audit checks for remaining gates.

## Verification

The complete original DLL passed `test-apply` with nine unique edits and post-write analysis. 129 tests passed, four skipped, including real instruction windows and negative cases for loop edges, reason values, argument disagreement, register clobbering and unclassified predicates. The original source remained unchanged.

This run verifies binary structure and the patched archive on Linux. Browser/uBlock runtime behavior on native Windows has not been verified.

The final archive DLL SHA256 equals the independently patched/verified copy. Exactly 33 bytes changed across the nine approved instruction ranges; every other byte is identical to the original. Full previously patched CfT 8158.0 and ordinary Canary 8158.2 DLLs remain recognized as patched.
