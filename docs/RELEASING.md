# Releasing Sondakit

Versions are [semver](https://semver.org) without the `v` prefix in the source
tree (`0.2.0`); git tags and GitHub releases carry the prefix (`v0.2.0`).
The version lives in four files and must agree everywhere — the release
workflow refuses to build when they differ:

- `Cargo.toml` (`[workspace.package]`)
- `apps/app/src-tauri/tauri.conf.json`
- `apps/app/package.json` and `apps/app/package-lock.json`

## Cut a release

```bash
scripts/set-version.sh 0.2.0
# add a "## v0.2.0 — ..." section to CHANGELOG.md (used as release notes)
git add -A && git commit -m "Release v0.2.0"
git tag v0.2.0
git push origin main v0.2.0
```

Pushing the tag starts the **Sondakit Release** workflow. Alternatively run
that workflow manually from the Actions tab with the version as input — it
creates and pushes the tag itself, and can mark the release as a pre-release.

The workflow verifies the version, runs the full test suite, builds every
platform and publishes a GitHub Release with `SHA256SUMS.txt`:

| Asset | Contents |
|---|---|
| `Sondakit-<version>-windows-x64-setup.exe` | Windows NSIS installer (per-user, no admin) |
| `Sondakit-<version>-windows-x64-portable.exe` | Single-file portable Windows build; data is stored in `data/` next to the EXE |
| `Sondakit-<version>-windows-x64-portable.zip` | Portable ZIP (`Sondakit.exe` + `sondakit.portable` marker) for USB sticks |
| `Sondakit-<version>-linux-x64.AppImage` | Linux AppImage |
| `Sondakit-<version>-linux-x64.deb` | Debian/Ubuntu package |
| `Sondakit-<version>-linux-x64.tar.gz` | Plain Linux binary tarball |
| `Sondakit-<version>-android-arm64.apk` | Android APK (arm64-v8a) |

## Android signing

Without repository secrets the APK is signed with a throwaway CI test key and
named `...-android-arm64-test-signed.apk`; it installs, but cannot update an
install signed with a different key. For real releases set these secrets:
`ANDROID_KEYSTORE_BASE64` (base64 of the keystore file),
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.

## CI artifacts

Every push to `main` runs **Sondakit CI**, which builds the same Windows,
Linux and Android artifacts (unversioned names) and uploads them as workflow
artifacts, so platform breakage is caught before a release is tagged.
