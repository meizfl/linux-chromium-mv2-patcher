# Optional binary modes

`--optimize` embeds startup arguments into the executable. It does not rebuild
Chromium, compile a feature back into the browser, or guarantee a performance
improvement. Unknown Chromium switches/features remain unknown after embedding.

## Startup defaults

The default input is `flag.txt` beside `mv2build.py` and `mv2ctl.py`. The supplied
file contains the requested GPU, rendering, interface and process arguments.
Whitespace and shell-style quotes separate arguments; `#` introduces a comment.
Each argument must be a `--switch` or `--switch=value`.

```sh
python3 mv2ctl.py --optimize /path/to/chrome
python3 mv2ctl.py apply /path/to/chrome --optimize --yes
python3 mv2ctl.py analyze /path/to/chrome --optimize
python3 mv2ctl.py test-apply /path/to/chrome --optimize --output /tmp/chrome-test
python3 mv2build.py --target chrome-linux-canary --optimize
python3 mv2build.py --target chrome-win64-canary --optimize
python3 mv2build.py --target chromium-arch --optimize --flags-file ./my-flags.txt
```

Defaults precede the existing command line, so explicit command-line switches
have priority. The complete feature-list argument is a single switch value:
an explicit `--enable-features=...` can replace the embedded list; it is not
merged by this patcher. Edit `flag.txt` and rebuild to change embedded defaults.
The runtime does not read `flag.txt`, and no launcher wrapper is required.

* Linux x86-64: a new RX ELF segment contains a startup trampoline and strings.
  The existing startup must match the supported libc entry sequence. The
  program-header table is relocated consistently; argv, envp and auxv retain
  their original argument/environment payloads.
* Windows x86-64: proven `GetCommandLineW` instruction sites are redirected
  inside the target executable, normally `chrome.dll`. The original IAT is
  preserved. RX code and RW state are separate, with x64 unwind data. The
  wrapper preserves the quoted executable token and prepends defaults before
  explicit switches. An overlong Windows command line falls back to the
  original string instead of overflowing its private buffer.
* Mach-O does not support embedded startup defaults.

Startup defaults are enabled for builds and for direct apply and test-apply. Use
`--no-optimize` to skip them.

For regular targets the builder produces separate `-opt` archives. Its cache identity includes the
parsed flags, and the archive sidecar records the embedded configuration.
Existing MV2 verification remains a prerequisite. Direct modifications create a
`.mv2mods.orig` backup in addition to the existing `.mv2orig` MV2 backup.

```sh
# Restore the pre-modification binary (normally already MV2-patched):
python3 mv2ctl.py restore /path/to/chrome --optimize
# Restore the original pre-MV2 binary using the original command:
python3 mv2ctl.py restore /path/to/chrome
```

An integrity-checked footer identifies a previously modified executable. The
same configuration is a no-op; changing flags/modes requires restoring first.
The footer's hashes detect corruption; they do not prove runtime compatibility.
Arch Chromium 158.0.8127.107 was launched with embedded defaults and explicit
arguments using a temporary profile. Windows patch planning was checked on
Chrome Canary 160.0.8192.0. Windows execution has not been verified.

## Separate Chrome menu animation mode

Both commands accept `--chrome-branding` and `--optimize` together. The
branding option currently recognizes Google Chrome Canary 160.0.8192.0 for
Linux, verifies its menu handlers and Lottie resource, and embeds
`ToolbarGlowUp` in the enabled feature defaults. Other binaries fail
preflight before modification.

The requested `BrowserAppMenuButton::ButtonPressed` animation and its
`OnMenuClosed` counterpart are guarded by `GOOGLE_CHROME_BRANDING` in the exact
158.0.8127.107 sources. `browser_resources.grd` separately excludes
`IDR_APP_MENU_LOTTIE` from non-branded builds. The examined Arch binary has the
short menu-dispatch-only callback at virtual address `0x91390c0` (file offset
`0x91380c0`). In the examined proprietary Chrome 160.0.8192.0 resources, Lottie
resource `11518` decodes to `[Prog] menu`; the examined Arch resources have no
such decoded animation.

A working binary transplant needs an added Lottie resource and proven calls to
the target build's animation machinery for both opening and closing. A GN
argument cannot restore code or assets removed by the C++ preprocessor.

Sources:
* https://chromium.googlesource.com/chromium/src/+/158.0.8127.107/chrome/browser/ui/views/toolbar/browser_app_menu_button.cc
* https://chromium.googlesource.com/chromium/src/+/158.0.8127.107/chrome/browser/browser_resources.grd
* https://chromium.googlesource.com/chromium/src/+/158.0.8127.107/build/config/chrome_build.gni

Arch Chromium still requires a transplant of both the missing callbacks and
their resource. The combined command currently works with the verified Google
Chrome build.

```sh
python3 mv2ctl.py --optimize --chrome-branding /path/to/chrome
python3 mv2build.py --target chrome-linux-canary --optimize --chrome-branding
```
