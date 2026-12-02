# Chrome 160 block-search validation — 2026-11-13

## Shared rules

- Resolve unsupported-manifest resource by exact English message content in the matching DataPack, including aliases; never infer validity from an ID range.
- Link install entry and outlined policy via actual branch targets and all four safe exits.
- Decode additional inlined re-enable blocks by operand relationships, flags, type/location exclusions, reason `0x800000`, and insertion/bypass exits. The patch forces the existing reason-removal path.
- Audit both manifest control flow and unclassified unsupported-manifest error calls. Profile minima do not suppress unknown blocks.

| Linux build | Resource ID resolved from assets | Unique edits | Result |
| --- | --- | --- | --- |
| Chrome for Testing 160.0.8155.0 | 5321 (`0x14C9`) | 8 | Original and patched copy verified; includes extra inlined re-enable gate |
| Chrome Canary 160.0.8156.0 | 5315 (`0x14C3`) | 7 | Original and patched copy verified |
| Chrome Canary 160.0.8158.0 | 5323 (`0x14CB`) | 7 | Original and patched copy verified; archive built |

Original SHA256 hashes agree with recorded instruction-fixture metadata for all three builds. 8155/8158 were downloaded from official distribution servers; the 8156 original was reconstructed from the installed patched copy using the recorded original instruction bytes and verified by full SHA256.

## Regression and runtime scope

116 unit tests passed, 4 skipped. Negative cases cover unrelated/malformed resource data, aliases, changed policy fields and exits, unknown error emitters, and multiple inlined gates.

8158 runtime: supplied uBlock 1.75.0 loaded successfully through CDP, and its MV2 background page ran. Since CDP `loadUnpacked` installs for the session, startup QA separately seeded an ordinary unpacked registration with developer mode enabled and the persisted MV2 reason `8388608` in an isolated temporary profile. After restart, that reason was absent and the background page ran. This is a startup-policy test with a seeded registration, not a claim about a Web Store installation.

Negative control: unpatched 8158 rejected the same uBlock as an unsupported manifest version.

The rules cover the tested layouts and resource renumbering. The bounded audit is not a proof of compatibility with every future 160 release; changed semantics or unsupported instruction forms still require review and fail closed when detected.
