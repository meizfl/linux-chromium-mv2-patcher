# Arch Chromium 158 animation prototype

The prototype uses Arch Chromium 158.0.8127.107-1 x86-64 with MV2 already
patched and startup defaults from flag.txt. The modified executable and its
resources.pak must stay together in the same browser directory.

The two assembly files document the experimental open and close hooks.
They target the exact Arch binary with SHA256
`806a23e46f1ad6ecf96fb50c67ecd8ebfde10b5f7110b2adc94435c7fcc80f6a`.
The original resource pack has SHA256
`a0effc30d9f3711c893167652b28ad8795a095d55dcdc748564bb5d36174cb4a`.

The prototype supplies the menu Lottie data under the unused Arch resource
ID 15615 and uses the existing animation player at 0xd4b6c60. The entry hooks
are 0x91390c0 and 0x9139f00. Both resume the original menu operation. The
opening sequence pauses at its last frame, and the closing sequence resets
the icon. The experiment is specific to this build.

The prototype ran with a temporary profile under Xvfb. Captures limited to
the icon area recorded 8 distinct frames on opening and 9 on closing.
Integration into the production --chrome-branding switch is pending.
