# The page's fonts

The fonts `darb serve`'s page uses, embedded in the binary (`go:embed`) and
served by darb itself: the page loads nothing from another server.

Each file is **exactly as downloaded** from Google Fonts' subsets: no
subsetting, renaming of the font or any other change. Each family's licence,
the SIL Open Font License 1.1, is in `OFL.txt` beside its files, and is
served with them (`/fonts/<family>/OFL.txt`).

`TestFontsAreAsListed` (`internal/serve`) checks that each embedded file has
the SHA-256 below.

| File | Family, weights | Version | Source | SHA-256 |
|---|---|---|---|---|
| `inter/Inter-latin.woff2` | Inter, variable 400–800, Latin | 4.001 | `https://fonts.gstatic.com/s/inter/v20/UcC73FwrK3iLTeHuS_nVMrMxCp50SjIa1ZL7.woff2` | `3100e775e8616cd2611beecfa23a4263d7037586789b43f035236a2e6fbd4c62` |
| `ibm-plex-sans-arabic/IBMPlexSansArabic-400-arabic.woff2` | IBM Plex Sans Arabic 400, Arabic | 1.101 | `https://fonts.gstatic.com/s/ibmplexsansarabic/v15/Qw3CZRtWPQCuHme67tEYUIx3Kh0PHR9N6Ys43PWrfQ.woff2` | `6010e7fd0dce5d527583951750728cbe3c895efbd16aa0f809ab8c824878c9d8` |
| `ibm-plex-sans-arabic/IBMPlexSansArabic-500-arabic.woff2` | IBM Plex Sans Arabic 500, Arabic | 1.101 | `https://fonts.gstatic.com/s/ibmplexsansarabic/v15/Qw3NZRtWPQCuHme67tEYUIx3Kh0PHR9N6YPO_-CRXMR5Kw.woff2` | `90aef64fea9794f232332e907d45810ab268d1a11721340025eba2a2cdb36d5c` |
| `ibm-plex-sans-arabic/IBMPlexSansArabic-600-arabic.woff2` | IBM Plex Sans Arabic 600, Arabic | 1.101 | `https://fonts.gstatic.com/s/ibmplexsansarabic/v15/Qw3NZRtWPQCuHme67tEYUIx3Kh0PHR9N6YPi-OCRXMR5Kw.woff2` | `16734a5adb27b0f363e566cbbeacec480da0dc0baa19c8f0053251c2e2bc0eac` |
| `ibm-plex-sans-arabic/IBMPlexSansArabic-700-arabic.woff2` | IBM Plex Sans Arabic 700, Arabic | 1.101 | `https://fonts.gstatic.com/s/ibmplexsansarabic/v15/Qw3NZRtWPQCuHme67tEYUIx3Kh0PHR9N6YOG-eCRXMR5Kw.woff2` | `04c730b4292731ccedadd5bd80756124364ae4923895145d9cd7b1f28e443de1` |
| `jetbrains-mono/JetBrainsMono-latin.woff2` | JetBrains Mono, variable 500–700, Latin | 2.211 | `https://fonts.gstatic.com/s/jetbrainsmono/v24/tDbv2o-flEEny0FZhsfKu5WU4zr3E_BX0PnT8RD8yKwBNntkaToggR7BYRbKPxDcwg.woff2` | `83c005d49d8a6a50474c73a5a36ac0468076e9c4a29da7bdb14995d80560a5be` |

The version is the font's own (its `name` table, ID 5). The six files are
257,800 bytes.

## Licences

- **Inter:** Copyright (c) 2016 The Inter Project Authors. SIL Open Font
  License 1.1 (`inter/OFL.txt`).
- **IBM Plex Sans Arabic:** Copyright © 2017 IBM Corp., with Reserved Font
  Name "Plex". SIL Open Font License 1.1 (`ibm-plex-sans-arabic/OFL.txt`).
  The files are not modified, so the reserved name may be kept.
- **JetBrains Mono:** Copyright 2020 The JetBrains Mono Project Authors. SIL
  Open Font License 1.1 (`jetbrains-mono/OFL.txt`).

## Replacing a file

Download the new file as it is, put it in place of the old one, and update
its row: the version (the font's `name` table), the source and the SHA-256
(`sha256sum`). Never subset or change a file here: a modified IBM Plex
file could no longer be called "Plex".
