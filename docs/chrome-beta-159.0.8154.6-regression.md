# Beta 159.0.8154.6 coverage regression

The new resource audit rejected file offset `0x47BC86C`: `mov edx, 0x1B03; call 0x47BED90`. Here `0x1B03` is a string length passed to a different function, not the unsupported-manifest resource ID. The numeric collision was genuine; the inference about the call was wrong.

The audit now derives `(argument register, direct call target)` from independently validated install blocks. An extra resource-number occurrence is coverage evidence only when it calls that formatter through the same argument slot. Matching numbers passed to another function or argument do not reject a profile. Unknown calls to the proven formatter still reject missing coverage.

Regression tests cover all three collision combinations (other callee, other argument, both) and retain the positive rejection case for an unclassified error emitter. 117 tests passed, 4 skipped.

Full Beta binary verification applied 7 unique edits to an isolated copy and verified the patched result. Previously patched full Linux 160.0.8155.0, 8156.0 and 8158.0 binaries all remain recognized as patched, with no pending edits.
