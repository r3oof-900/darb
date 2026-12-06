# The page's fonts

The fonts `darb serve`'s page uses, embedded in the binary (`go:embed`) and
served by darb itself: the page loads nothing from another server.

Each file is **exactly as downloaded**: no conversion, subsetting, renaming
of the font or any other change. Each family's licence, the SIL Open Font
License 1.1, is in `OFL.txt` beside its files, and is served with them
(`/fonts/<family>/OFL.txt`).

`TestFontsAreAsListed` (`internal/serve`) checks that each embedded file has
the SHA-256 below.

| File | Family, weights | Version | Source | SHA-256 |
|---|---|---|---|---|
| `cairo/Cairo-Regular.ttf` | Cairo 400 | 3.130 | Google Fonts, Cairo family download, `static/Cairo-Regular.ttf` | `7560e24bb16a57b5085b1efe01956c4d6e7ae9cbf0efbc9767efa4738d8b965b` |
| `cairo/Cairo-Medium.ttf` | Cairo 500 | 3.130 | Google Fonts, Cairo family download, `static/Cairo-Medium.ttf` | `d5deeb1e71576bddd58b1e03fbbaf5522310878a623b4e91d08ed931a2e1b64c` |
| `cairo/Cairo-SemiBold.ttf` | Cairo 600 | 3.130 | Google Fonts, Cairo family download, `static/Cairo-SemiBold.ttf` | `6818d5e059e07a4e2d59e049dcd00bd1d47e86710b4ea877f71adfff2816ef1b` |
| `cairo/Cairo-Bold.ttf` | Cairo 700 | 3.130 | Google Fonts, Cairo family download, `static/Cairo-Bold.ttf` | `443f8f45f5ded2d8b8222f6945f3d6d7a7df7b4442a942ce0639d2781d309ca3` |
| `cairo/Cairo-ExtraBold.ttf` | Cairo 800 | 3.130 | Google Fonts, Cairo family download, `static/Cairo-ExtraBold.ttf` | `76e8457c9d07dcc70ed3d027274407832aad31c4998766973aa93d9534d0a835` |
| `jetbrains-mono/JetBrainsMono-latin.woff2` | JetBrains Mono, variable 500–700, Latin | 2.211 | `https://fonts.gstatic.com/s/jetbrainsmono/v24/tDbv2o-flEEny0FZhsfKu5WU4zr3E_BX0PnT8RD8yKwBNntkaToggR7BYRbKPxDcwg.woff2` | `83c005d49d8a6a50474c73a5a36ac0468076e9c4a29da7bdb14995d80560a5be` |

The version is the font's own (its `name` table, ID 5). The six files are
504,624 bytes: Cairo's five 473,192, JetBrains Mono 31,432.

Cairo is the page's font, in Arabic and in English. It has no arrows (← →):
the system's fonts after it in the stack draw them. JetBrains Mono is only
for technical names and numbers.

## Licences

- **Cairo:** Copyright 2009 The Cairo Project Authors
  (https://github.com/Gue3bara/Cairo). SIL Open Font License 1.1
  (`cairo/OFL.txt`, from that repository, `OFL.txt` at commit
  `73d16933c6a0f341c27a69e401da83dcb0d53114`; stored with LF line endings).
- **JetBrains Mono:** Copyright 2020 The JetBrains Mono Project Authors. SIL
  Open Font License 1.1 (`jetbrains-mono/OFL.txt`).

## Replacing a file

Download the new file as it is, put it in place of the old one, and update
its row: the version (the font's `name` table), the source and the SHA-256
(`sha256sum`). Never convert, subset or change a file here.
