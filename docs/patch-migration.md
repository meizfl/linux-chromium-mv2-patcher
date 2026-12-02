# Patch migration and shared Linux/Windows collection discovery

Linux Canary 160.0.8159.0 initially lacked only the N6 collection proof. The loop has the same policy and iterator structure as Windows 8159, but uses the SysV ABI: iterator and bitmask live in callee-saved registers, and the end pointer is saved/restored through a stack slot around collection.

The common collection decoder now handles both supported ABIs. It proves policy operands, all four unaffected exits, both tree-advance paths, the back edge, the reason store, collection-call setup and state restoration. It does not match the whole intervening loop as one version-specific byte string. Existing profile minima and coverage requirements remain unchanged.

## Applying a newer patch implementation

- `analyze` reports a validated migration plan with pending edit count and already patched instruction count.
- `test-apply` completes missing edits on a detached copy and verifies the result, including partially patched input.
- `apply` completes missing edits when the existing `.mv2orig` is a verified original of that same binary version. It preserves that original backup.
- A foreign/stale backup is refused and neither source nor backup is changed. Install the new browser version with its own matching original; do not carry a previous version's backup over it.
- If recognition is incomplete, the log reports the closest family and missing/unexpected roles, plus unclassified MV2 branch addresses. The enormous dictionary of every profile is no longer printed. Similarity does not authorize a patch.

The bounded coverage audit also runs on partially recognized modern families, so a missing mandatory role can be accompanied by the actual unknown branch in the build log.

## Validation

Exact Linux 8159 original: 322653512 bytes; full SHA256 recorded in the real-instruction fixture. Seven edits passed copy-patching and post-write analysis. 134 tests passed, four skipped. Tests include both ABI variants, wrong iterator/policy edges and restore slots, automatic completion of a six-of-seven partial patch with the original backup preserved, and refusal of a foreign backup without changes.

Native Linux runtime: supplied uBlock Origin 1.75.0 loaded as Manifest V2 and its background page ran. Startup QA seeded an ordinary unpacked registration with developer mode enabled and reason `0x800000` in a separate temporary profile. After browser restart, that reason was absent and the Manifest V2 background page ran again. CDP's initial session installation itself is not claimed to persist.

These proofs cover the supported structural forms and ABI differences. Unknown semantics remain blocked rather than being accepted solely by Chromium version.

Final checks: only 21 bytes changed across seven approved Linux instruction ranges; the archive binary SHA256 equals the runtime-tested copy. The full previously patched Windows 8159 DLL also passes the shared analyzer with zero pending edits and nine already patched instructions.
