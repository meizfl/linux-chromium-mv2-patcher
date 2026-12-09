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
same configuration is a no-op. Changing flags or adding branding rebuilds
the image from the matching `.mv2mods.orig` backup when available.
The footer's hashes detect corruption; they do not prove runtime compatibility.
Arch Chromium 158.0.8127.107 was launched with embedded defaults and explicit
arguments using a temporary profile. Windows patch planning was checked on
Chrome Canary 160.0.8192.0. Windows execution has not been verified.

## Separate Chrome menu animation mode

Both commands accept `--chrome-branding` and `--optimize` together. The
branding option can enable the native animation in the verified Linux Google
Chrome Canary layout or transplant the animation into supported Linux x86-64
Chromium layouts. It embeds `ToolbarGlowUp` in the enabled feature defaults.
Unrecognized layouts fail preflight before modification.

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

```sh
python3 mv2ctl.py --optimize --chrome-branding /path/to/chrome
python3 mv2build.py --target chrome-linux-canary --optimize --chrome-branding
```

### Arch Chromium x86-64

The Arch profile validates the binary and the resource pack, adds the two menu
animation calls, and installs the Lottie data under an unused resource ID.
The profiles cover the layouts observed in 158.0.8127.107-1 and
159.0.8154.58-1. For the tokenized allocator layout in 159, the patch
reads the allocation token and the color getter slot from the target
menu button’s own animation call sequence. Supply a donor pack containing
the verified menu animation resource.

```sh
python3 mv2ctl.py apply /path/to/chromium --chrome-branding \
  --branding-resources /path/to/chrome-canary/resources.pak
python3 mv2build.py --target chromium-arch --chrome-branding \
  --branding-resources /path/to/chrome-canary/resources.pak
```

For `test-apply`, put the output binary in a separate directory without an
existing `resources.pak` and use the matching browser assets. Restoring the
binary leaves the added, unused Lottie entry in the pack.


### Chromium Snapshot and Brave Nightly

The Linux x86-64 profiles include Chromium Snapshot 161.0.8198.0 (revision
1760285), Brave Origin Nightly 159.1.102.44 and the Helium layout. Each profile
checks the executable and its resource pack before installing its hooks. The
donor pack can come from any release containing the verified Lottie payload.
The donor resource ID can vary.

The Snapshot profile accepts the original executable and its verified MV2
patch. For standalone animation in Brave and Helium, use the independent branding path:

```sh
python3 mv2ctl.py apply /path/to/brave --chrome-branding --branding-only \
  --branding-resources /path/to/chrome-canary/resources.pak
python3 mv2ctl.py apply /path/to/helium --chrome-branding --branding-only \
  --branding-resources /path/to/chrome-canary/resources.pak
```

The two profiles were launched under Xvfb with temporary profiles and captured
on opening and closing the menu. Brave's separate MV2 analyzer rejected this
build, so the Brave run covered branding and embedded defaults only.

### How newer Linux builds are matched

The transplant selects the instruction layout rather than the browser version
or the executable checksum. It checks both menu callbacks, their continuations
and an existing animation caller. Branch and call destinations are read from
the target executable. The resource ID follows the matching toolbar asset in
the target pack. A different compiler layout, missing animation code, or a
conflicting resource ID can still require a new layout profile.

## Experimental app-menu search

`--fix-search` matches the Linux x86-64 Views layout verified on Arch Chromium
158.0.8127.107-1. It enables the
existing search field and routes printable BMP characters to it through Chromium's
text field handler. The menu continues to use its original search backend.
The patch also asks the field to take focus and routes editing keys through
its existing handler. Backspace and Ctrl+A followed by typing were verified.
The search field can take focus inside the inactive menu widget. Visible
caret, mouse drag selection and Delete were verified with embedded defaults.
Full IME and supplementary Unicode characters still need work.

```sh
python3 mv2ctl.py test-apply /path/to/chromium --fix-search --optimize \
  --output /path/to/test-copy/chromium
python3 mv2build.py --target chromium-arch --fix-search --optimize
```

The test copy needs the original browser assets. The patch checks instruction
patterns and their branch targets before using the existing search backend.
It requires the target build to contain that backend and a supported layout.
Windows has no verified search hook layout. Under a virtual X server with
embedded defaults, typing
`chromium` displayed results and clicking a result opened the profile settings.
Typing `нас` with a Cyrillic keyboard layout also displayed matching menu items.

The search field also handles Ctrl+C, Ctrl+X and Ctrl+V through Chromium's
editing handler. Escape clears a nonempty field, and a second Escape closes
the menu. Clearing the query with Escape, Backspace, Delete or Cut restores the original
menu sections through the search field’s existing Back callback.

## Find Windows builds on GitHub

Run `python mv2updates.py --channel stable --installed 158.0.8127.107` to
compare an installed version against the project's recent Windows release
archives. Add `--testing` for Chrome for Testing or `--no-optimize` for archives
without embedded defaults. The output contains the download URL and the SHA256
recorded in the project's archive sidecar.

This command is a release check. Installation of the portable archive is
manual. The native Windows updater uses the Omaha protocol and a separate
service. GitHub Releases hosts the portable artifacts and their checksums.

Windows archives built by `mv2build.py` include `Launch-MV2-Chrome.cmd` and
`Check-MV2-Updates.cmd` next to `chrome.exe`. Extract each release into a
separate folder outside the installed Chrome directory. The launcher uses a
per-target profile under `%LOCALAPPDATA%\Chromium-MV2`, so a new archive can
reuse the portable profile. The release checker requires Python for Windows
and uses the archive's channel and optimization variant by default.

The builder extracts the browser payload without running the vendor installer
or registering the portable copy with Google Update. This does not isolate a
binary patched in place under an existing Google-managed installation.

## Patch an installed Windows Chrome

Close Chrome completely, then run in PowerShell with write access to its
installation directory:

```powershell
py -3 .\mv2ctl.py apply 'C:\Program Files\Google\Chrome\Application\chrome.exe'
```

On Windows the patcher reads the launcher's version and selects the matching
`chrome.dll` in the version directory. You can also pass that DLL directly.
The installed shortcut and the existing profile continue to launch Chrome.
Use the same path with `restore` to restore the saved original DLL.

Google Update can replace an in-place patch by installing a new version.
For managed Windows installations, configure **Google Update → Applications →
Google Chrome → Update policy override → Disable updates** for the relevant
Chrome channel. Manage browser updates separately if using this policy, and
reapply the patch after each supported upgrade. GitHub Releases checks are
available through `mv2updates.py`.

### Reapply the patch automatically after a Windows update

Install the project's Python dependencies and register the watcher in PowerShell.
For a per-user Chrome installation, pass its actual launcher path:

```powershell
python.exe -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\Install-MV2-ChromeWatch.ps1 -Python .\.venv\Scripts\python.exe -Chrome "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
```

For Chrome in Program Files, put the patcher checkout and an all-users Python
installation in administrator-controlled directories under Program Files. Install the
dependencies into that Python installation and run PowerShell as administrator:

```powershell
.\Install-MV2-ChromeWatch.ps1 -Chrome 'C:\Program Files\Google\Chrome\Application\chrome.exe' -Elevated
```

Use `-Python` to select the interpreter explicitly. The task runs while the
registering user is signed in, checks every two minutes by default, and uses the
standard patcher's validation, backup, and atomic replacement. It waits until
Chrome is closed. An unsupported DLL stays untouched and is checked again when
Chrome or the patcher changes. Google Update keeps its existing configuration.
Pass `-Optimize` to also apply the Windows startup defaults where supported.
The installer prints the log path.

Remove the task before restoring the original DLL:

```powershell
Stop-ScheduledTask -TaskName 'Chromium MV2 patch watcher'
Unregister-ScheduledTask -TaskName 'Chromium MV2 patch watcher' -Confirm:$false
```
