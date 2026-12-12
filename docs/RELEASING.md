# Verifying and rebuilding a release

Every release is built by `.github/workflows/release.yml` from a `v*` tag of
this repository: GoReleaser builds six archives (Linux, macOS and Windows on
amd64 and arm64), an SPDX SBOM per archive and `checksums.txt`; cosign signs
`checksums.txt` keylessly; GitHub attests the build provenance of every
archive, SBOM and `checksums.txt`.

## Verify the files

With the release files in one directory (here v0.1.0):

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github.com/r3oof-900/darb/.github/workflows/release.yml@refs/tags/v0.1.0$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum -c checksums.txt --ignore-missing
gh attestation verify darb_0.1.0_linux_amd64.tar.gz --repo r3oof-900/darb
```

`gh attestation verify` works the same for every archive, SBOM and
`checksums.txt`; its JSON output (`--format json`) names the signer
workflow, the tag and the commit. `darb version` prints the release, the full
commit and the rule catalog: `darb 0.1.0 (commit 2035313..., rule catalog
2.3.0)`.

## Rebuild at the tag

The build is reproducible: `-trimpath`, `-buildid=`, `CGO_ENABLED=0`, file
times from the commit, and (from the release after v0.1.0) every archive
member owned by `root:root`. This is how v0.1.0 was rebuilt, on Linux:

1. The Go version the release was built with:
   `go version -m darb` on its binary (v0.1.0 and v0.2.0: `go1.26.0`; from
   v0.3.0, the version `release.yml` pins: `go1.27.5`). Use exactly that
   version, not the latest of its line; check its SHA256 against
   <https://go.dev/dl/> before unpacking.
2. GoReleaser v2.19.0 (the version `release.yml` pins), its SHA256 checked
   against its release's `checksums.txt` (its GitHub attestation, or cosign,
   for the signature).
3. Clone at the tag and check the commit:

   ```sh
   git clone https://github.com/r3oof-900/darb.git && cd darb
   git checkout v0.1.0
   git rev-parse HEAD   # must be the commit darb version prints
   ```

4. Build in release mode at the tag, without publishing:

   ```sh
   GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
     goreleaser release --clean --skip=publish,sign,sbom,announce
   ```

   Not `--snapshot`: a snapshot names its version `<version>-SNAPSHOT-<commit>`,
   which is written into the binary and the archive names, so it can never
   match a release. Nothing is published without a token.

5. Compare `dist/checksums.txt` with the release's, without the
   `*.spdx.json` lines (an SBOM holds its creation time):

   ```sh
   grep -v '\.spdx\.json$' /path/to/release/checksums.txt | sort -k2 > published.txt
   sort -k2 dist/checksums.txt | diff published.txt -
   ```

**v0.1.0:** both `.zip` archives are identical. The `.tar.gz` archives record
the build machine's file owner (uid 1001 on GitHub runners): a rebuild as
another user differs in that field only, and every file inside, the `darb`
binary included, is identical. Compare the extracted files, or rebuild as
uid 1001. Later releases set the owner to `root:root`, and CI builds every
change twice, the second time as another user, so all six archives must
match.

## Releasing (maintainers)

- Tag the exact commit that was tested: `git tag -a vX.Y.Z -m "darb vX.Y.Z" <commit>`,
  then push the tag only. `release.yml` tests it again, then builds, signs,
  attests and opens a **draft** release.
- Before publishing the draft: the six archives, their SBOMs,
  `checksums.txt` and `checksums.txt.sigstore.json` are attached, and
  `darb version` from the linux/amd64 archive prints the version, the tagged
  commit and the rule catalog. Release notes name pull requests, not internal
  item numbers. Mark it Latest (not a pre-release, unless the tag is
  `-rc.N`), then publish.
- Before tagging: `release.yml` pins the Go that builds the release
  (`go-version`, exact). Raise it to the latest patch release when Go
  publishes a security fix; go.mod's `go` line stays the minimum for
  building from source.
- After publishing: the Go version (`go version -m`), a rebuild at the tag
  as above, and `checksums.txt` compared. **Next release (the first with
  archive members owned by root): all six archives, the `.tar.gz` included,
  must be identical in the rebuild.**
- Date the release in CHANGELOG.md in a pull request after the tag, so the
  tag stays on the tested commit.
