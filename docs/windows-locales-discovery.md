# Windows Canary locale discovery correction

The ordinary Canary 160.0.8158.0 failure log has all required machine-code anchors, but rejects the unsupported-manifest resource `0x14BD`. No locale-resource resolution line appears. Windows installers use `Locales/en-US.pak`; the discovery helper previously searched only lowercase `locales` on Linux.

Discovery now checks both directory spellings in the DLL directory and its parent. The resource still must resolve to the exact unsupported-manifest message; no numeric ID or branch validation was loosened.

Validation: 118 tests, 4 skipped, covering uppercase Windows directories at both locations and detached-copy verification. Full official Chrome for Testing Windows 160.0.8158.0 was patched with 8 unique edits and passed post-write analysis. Its resource is also `0x14BD`.

The ordinary Canary server now returns 160.0.8158.2 and refuses a pinned request for 8158.0. Consequently, the original ordinary-Canary 8158.0 DLL has not been independently re-tested. The retrieved 8158.2 installer has a separate, substantially different 536766104-byte DLL layout and was unsupported at that stage. Support has since been added with eleven edits; see [the inline-policy report](./windows-160.0.8158.2-inline.md). The downloaded installer checksum matches official metadata.
