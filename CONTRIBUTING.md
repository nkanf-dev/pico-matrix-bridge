# Contributing profiles

Each profile lives in `profiles/<key>/` with `manifest.json`, `recipe.json`, `code/`, and `apk/`. A profile owns its application-specific matching and patching logic; shared APK inspection, runtime embedding, signing, and installation stay in `modules/`.

1. Open an issue with the app package name, version, headset model, and observed behavior. Never upload proprietary APKs, credentials, or signing keys.
2. Add `manifest.json` with a unique `profileKey`, `packageMatcher`, `priority`, and `entryClass`. Use the `generic` profile for standard native Matrix apps; add a specific profile when additional patching is needed.
3. Keep application recipes and patching code inside `profiles/<key>/` and add unit tests covering your changes. Run `./scripts/verify.sh` before opening a PR.
4. For local integration builds, sign profiles with a key you control and pass its public certificate to `scripts/build_profile.py --key <key> --variant release --development-profile-certificate <cert.pem> --output <dir>`, then pass the same certificate to `scripts/build_lab.py`.
5. Use Conventional Commits for commit messages.

Maintainers review changes and run the `Publish signed profile` workflow on `main`, which signs the profile using the dedicated `profile-publishing` environment key and publishes a timestamped GitHub Release (`<key>-profile-YYYYMMDDTHHMMSSZ`).
