# IBM Plex fonts

The web UI's fonts (ADR 0015, amendment of 2026-12-17): the faces the
stylesheet uses, Latin 1 subset, WOFF2. They are embedded in the binary
and served from `/ui/static/fonts/`.

Copyright © 2017 IBM Corp. with Reserved Font Name "Plex". Licensed under
the SIL Open Font License, Version 1.1; see [LICENSE.txt](LICENSE.txt),
which is the `LICENSE.txt` of both packages below.

The files are unmodified copies of `fonts/split/woff2/<name>` from IBM's
npm packages (https://github.com/IBM/plex):

| File | Package | SHA-256 |
| --- | --- | --- |
| `IBMPlexSans-Regular-Latin1.woff2` | `@ibm/plex-sans` 2.0.0 | `bdb53f2af84b15e0a742428f5e199dacc3e6fd60776f0aebd9f700e2c97c960f` |
| `IBMPlexSans-Medium-Latin1.woff2` | `@ibm/plex-sans` 2.0.0 | `668a0d9eabbfac0925f431988f56222b8b989ad66a0a78e91bc5889f73fe274a` |
| `IBMPlexSans-SemiBold-Latin1.woff2` | `@ibm/plex-sans` 2.0.0 | `8251b7fc61b580c2f52550fa69b3c49fb94fc333815ad301ca6b1f6d15420f85` |
| `IBMPlexMono-Regular-Latin1.woff2` | `@ibm/plex-mono` 2.5.0 | `e8993d946649b9d01abb1ed06d574b19d8ea3e66b5c3948602db335c44c18e56` |
| `IBMPlexMono-Medium-Latin1.woff2` | `@ibm/plex-mono` 2.5.0 | `41201b658a328b9d00368215c2f1102770f80b15952ab82631e4006255e6365d` |

Package tarballs (npm registry integrity):

- `https://registry.npmjs.org/@ibm/plex-sans/-/plex-sans-2.0.0.tgz`
  `sha512-iGvuyYd1nBw5ojlspC+uMKvQNd1rlbPR4LX9bzn6KsnXULPemANYmHyZPlrDGDBWaJb84crU/A4rNoH5dl3/Wg==`
- `https://registry.npmjs.org/@ibm/plex-mono/-/plex-mono-2.5.0.tgz`
  `sha512-STBJIPxPomOYPmBMO7z5TKPJUotAF9u3gAUumTqVgwgrAO+K4FRNh0MlhsoJjKhJKsMbBJR10/bk4inkj/wc1w==`

Fonts are served as immutable for a year, so never replace a file in
place. To update, add the new file under a new name (for example with the
package version in it), point `../style.css` at it, remove the old file
and update the checksums here and in `../../fonts_test.go`.
