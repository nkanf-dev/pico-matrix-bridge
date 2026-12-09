# Continuous VD profile adaptation

`Adapt new VD builds` checks the official download metadata every six hours. An unchanged build only runs the metadata job; it does not download an APK, compile Android code or call a model. New builds run on disposable GitHub-hosted runners.

## Flow

```mermaid
flowchart TD
  A[Official PICO download metadata] --> B{New build or explicit recheck?}
  B -- No --> C[Check whether current input and recipe are published]
  B -- Yes --> D[Download once and verify size, MD5, package and APK signature]
  D --> E[Relocate managed operands and unique native contexts]
  E -- Checks pass --> F[Compile and compare Python with JVM output]
  E -- Relocation fails --> G[OMP autonomous agent inspects APK and updates code/recipe]
  G --> H[Run ./scripts/verify.sh and Python/JVM differential checks]
  F --> I[Export validated git patch]
  H --> I
  I --> J[Promote job applies patch, commits, pushes to main]
  J --> K[Dispatch isolated publisher for exact commit]
  C -- Missing release --> K
  K --> L[Signing environment verifies, signs and publishes]
```

The deterministic path updates input hashes, version metadata, the actual APK signer, signer-derived constants, loader digest/size, `AndroidNativeWindow::set_Surface` package-length checks, `disabledAot` bindings for IL-only patched assemblies (so Mono never shadows patched IL with stale AOT code), and checked operand locations. Unregistered package-name length checks in managed assemblies fall through to the autonomous agent instead of publishing a broken recipe.

## Autonomous Agent

The runtime is OMP `18.1.17` with `gpt-kanglives/gpt-6-luna`. When deterministic relocation succeeds, no model is called. When upstream adds or changes checks, OMP runs directly in the repository with its native coding, file, and shell tools and read-only access to the downloaded APK.

Agent edits are gated by automated verification instead of manual approval:

- Full `./scripts/verify.sh` build, unit tests, Android lint, and API checks (all modules live under `modules/`).
- Real-APK Python and JVM differential verification (`test_vd_integrity.py` and `test_portable_profile.py`).
- Patch boundary checks blocking modifications to `.github/workflows/`, `profiles/signing/`, or binary artifacts.

The analysis job has no repository write permission, no `PICO_AUTH_JSON` passed to OMP, and no signing keys. Signing stays isolated in `publish-profile.yml` (`profile-publishing` environment).

## Credentials

The `vd-adaptation` GitHub environment is restricted to the `main` branch:

- `PICO_AUTH_JSON`: SDK session for an account that owns VD.
- `KANGLIVES_API_KEY`: provider key from the maintainer's PrimeAgent configuration.

Use `scripts/adaptation/configure_secrets.py` locally to sync credentials into GitHub environment secrets.

## Manual operation

```sh
# Cheap observation; no commit or release.
gh workflow run adapt-vd.yml -f dry_run=true

# Full current-build rehearsal with agent; no release.
gh workflow run adapt-vd.yml -f dry_run=true -f recheck_current=true -f force_agent=true

# Refresh and publish the current build.
gh workflow run adapt-vd.yml -f dry_run=false -f recheck_current=true
```

Existing releases are identified by both the input APK hash and canonical recipe hash in their release notes, so rechecking the same build after a recipe update commits and republishes the updated profile.
