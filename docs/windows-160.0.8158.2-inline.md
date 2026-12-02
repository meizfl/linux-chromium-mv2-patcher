# Windows Canary 160.0.8158.2: alternate inline policy

The official installer SHA256 was verified against Omaha metadata. Its x86-64 DLL is 536766104 bytes and has a different compiler layout from 8158.0. Resource renumbering alone does not describe the difference.

## Verified patch plan

| File offset | Purpose |
| --- | --- |
| `0x8302376` | Additional entry into shared startup policy |
| `0x830244C` | Startup collection: skip collecting MV2 extensions |
| `0x8303172` | Re-enable helper: retain the existing reason-removal path |
| `0x8303250` | Startup disable helper: take its normal epilogue |
| `0x880B487` | Inlined impact decision in the loading path |
| `0x94BA12C` | Clear the affected-status result |
| `0x95A580A` | Additional entry into shared re-enable policy |
| `0x95A58E4` | Inlined impact decision before reason-set update |
| `0x9600655` | Additional entry into shared install policy |
| `0x9600733` | Install policy: bypass unsupported-manifest error path |
| `0x9601720` | MustRemainDisabled: use the false-result path |

There are 12 role landmarks but 11 unique edits: the validated install branch supplies both an impact proof and an install-error proof. Identical edits are deduplicated by address.

## Control-flow findings

The first eight proved edit locations were insufficient: coverage identified three additional version branches which enter already-validated policy blocks. Each has its own conditional edge into the detail block and an unconditional edge to the same unaffected exit. The new search links these by both actual targets and the same extension operand. It does not infer association from a function start or distance window. Patched entries are recognized only if this association can be recovered uniquely.

The install proof resolves resource `0x14BD` from matching `Locales/en-US.pak`, follows the affected edge to the actual formatter call, and verifies the unaffected edge separately. The resource audit now understands the R8D argument form as well as ESI/EDX, and still requires the proven formatter target and argument slot.

The startup collection and disable helper retain checks of the `0x800000` reason and their normal iteration/epilogue. The re-enable branches select the existing unaffected path which removes the persisted MV2 reason; they do not jump past cleanup. Unrelated manifest-version/CSP logic is preserved.

## Validation scope

The full original DLL passed `test-apply`: 11 edits and successful post-write analysis. Regression fixtures contain real instruction windows from this exact DLL. Tests cover original/patched recognition, another independent entry into an existing block, crossed destinations, changed type/location/reason fields, localized-message identity, R8D error coverage, deduplicated role aliases, and unchanged CSP bytes.

124 tests passed, 4 skipped. This is binary/control-flow verification on Linux. Browser and uBlock runtime behavior on native Windows has not been verified in this run.
