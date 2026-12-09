#!/usr/bin/env python3
"""Observe, acquire once, adapt (deterministic or autonomous agent), verify, and stage a git patch."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.request

from analysis import ROOT, baseline, checked, derive, fingerprint, sample
from agent import run_agent
from observation import MetadataObservationError, auth_payload, download_info
from policy import canonical_recipe, validate_patch

TARGET_ID = '3540'
MAX_APK = 2 * 1024**3


class InputIdentityError(ValueError):
    """A trusted, credential-free explanation for an input identity mismatch."""


def identity_checked(condition, message):
    if not condition:
        raise InputIdentityError(message)


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def tool(name):
    sdk = Path(os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT') or '')
    path = sdk / 'build-tools' / '36.0.0' / name
    checked(path.is_file(), 'Android build tool 36.0.0 is missing: ' + name)
    return str(path)


def identity(apk, profile):
    text = subprocess.run([tool('aapt'), 'dump', 'badging', str(apk)], capture_output=True, text=True, check=True).stdout
    match = re.search(r"^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'", text, re.M)
    identity_checked(match is not None, 'Cannot parse APK package metadata')
    identity_checked(match[1] == profile['package'], 'Wrong APK package')
    identity_checked(re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]{0,63}', match[3]), 'Unsupported version name')
    signatures = subprocess.run([tool('apksigner'), 'verify', '--print-certs', str(apk)],
                                capture_output=True, text=True, check=True).stdout
    certificates = re.findall(r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$', signatures, re.M)
    identity_checked(bool(certificates), 'Cannot parse APK publisher digest')
    identity_checked(len(certificates) == 1, 'APK has multiple publishers')
    return int(match[2]), match[3], certificates[0]


def observed():
    from pico_store_lab.client import PicoStoreClient
    from pico_store_lab.protocol import StoreTarget, PicoAuth
    raw = os.environ.get('PICO_AUTH_JSON')
    checked(bool(raw), 'PICO_AUTH_JSON is missing')
    client = PicoStoreClient()
    target = StoreTarget(TARGET_ID, 'VirtualDesktop.Android', 'Virtual Desktop')
    item = download_info(client, target, PicoAuth(**auth_payload(raw)))
    return client, target, item


def acquire(client, target, version, apk):
    from pico_store_lab.protocol import PicoAuth
    raw = os.environ.get('PICO_AUTH_JSON')
    checked(bool(raw), 'PICO_AUTH_JSON is missing; renew the PICO session in the vd-adaptation environment')
    auth = PicoAuth(**auth_payload(raw))
    info = download_info(client, target, auth)
    checked(info.version_code == version and 0 < info.size <= MAX_APK, 'Download metadata changed or exceeds 2 GiB')
    md5 = hashlib.md5()
    written = 0
    try:
        with urllib.request.urlopen(info.url, timeout=60) as response, apk.open('xb') as out:
            while chunk := response.read(1024 * 1024):
                written += len(chunk)
                checked(written <= info.size and written <= MAX_APK, 'Download exceeds declared size')
                md5.update(chunk)
                out.write(chunk)
        checked(written == info.size and md5.hexdigest() == info.md5, 'Downloaded APK checksum/size mismatch')
    except Exception:
        apk.unlink(missing_ok=True)
        raise RuntimeError('Official APK download failed; session, ownership or transport needs attention') from None
    return info


def verify_candidate(apk, profile, recipe, work):
    """Run Python and actual JVM differential checks on the real APK."""
    cert = work / 'publisher.der'
    shutil.copyfile(ROOT / 'scripts/tests/fixtures/vd-test-signer.der', cert)
    profile_path = work / 'source.json'
    dump(profile_path, profile)
    recipe_path = work / 'candidate-recipe.json'
    dump(recipe_path, recipe)
    managed = work / 'managed'
    if managed.exists():
        shutil.rmtree(managed)
    managed.mkdir()
    subprocess.run([
        sys.executable, '-c',
        'import json, sys; from pathlib import Path; '
        'sys.path.insert(0, sys.argv[1]); '
        'from analysis import sample; '
        '_, images, *_ = sample(Path(sys.argv[2]), json.loads(Path(sys.argv[3]).read_text())); '
        '[Path(sys.argv[4], n).write_bytes(b) for n, b in images.items()]',
        str(ROOT / 'scripts/adaptation'), str(apk), str(profile_path), str(managed),
    ], cwd=ROOT, check=True)
    shutil.copyfile(cert, work / 'adapted-signer.der')
    env = dict(os.environ, MATRIX_VD_APK=str(apk), MATRIX_VD_PROFILE=str(profile_path),
               MATRIX_VD_CANDIDATE_RECIPE=str(recipe_path),
               MATRIX_TEST_CERT=str(cert), MATRIX_PORTABLE_RESEARCH=str(work / 'differential'),
               VD_RESEARCH_ROOT=str(work))
    for pattern in ('test_vd_integrity.py', 'test_portable_profile.py'):
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(ROOT / 'scripts/tests'), '-p', pattern, '-v'],
                       cwd=ROOT, env=env, check=True)
    return json.loads((work / 'differential/differential-evidence.json').read_text())


def export_git_patch():
    """Capture tracked and newly created files in the working tree as a validated git diff."""
    untracked = subprocess.check_output(
        ['git', 'ls-files', '--others', '--exclude-standard'], cwd=ROOT, text=True
    ).splitlines()
    if untracked:
        subprocess.run(['git', 'add', '-N', '--', *untracked], cwd=ROOT, check=True)
    patch = subprocess.check_output(['git', 'diff', '--no-ext-diff', 'HEAD'], cwd=ROOT, text=True)
    if patch.strip():
        validate_patch(patch)
    return patch


def restore_worktree():
    subprocess.run(['git', 'reset', '--hard', 'HEAD'], cwd=ROOT, check=False, capture_output=True)
    subprocess.run(['git', 'clean', '-fd'], cwd=ROOT, check=False, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk', type=Path, help='Existing sample, read in place')
    parser.add_argument('--source', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--force-agent', action='store_true')
    parser.add_argument('--recheck-current', action='store_true')
    args = parser.parse_args()
    checked(not args.work.exists() and not args.output.exists(), 'Output/work directory must be new')
    args.work = args.work.resolve()
    args.output = args.output.resolve()
    args.work.mkdir(parents=True)
    args.output.mkdir(parents=True)
    recipe_path = ROOT / 'profiles/vd/recipe.json'
    current = json.loads(recipe_path.read_text())
    default_source = ROOT / 'profiles/vd' / f"client-{current['profile']['appVersion']}-{current['profile']['versionCode']}-research.json"
    profile = json.loads((args.source or default_source).read_text())
    proof = json.loads((args.baseline or ROOT / 'profiles/vd/adaptation-baseline.json').read_text())
    report = {'schema': 1, 'state': 'observing', 'agentUsed': False}
    downloaded = None
    download_metadata = None
    modified_repo = False
    try:
        apk = args.apk.resolve(strict=True) if args.apk else None
        if apk is None:
            client, target, item = observed()
            report['observedVersionCode'] = item.version_code
            report['observedMetadata'] = {'versionCode': item.version_code, 'md5': item.md5, 'bytes': item.size}
            if (item.version_code == profile['versionCode'] and item.md5 == proof['apkMd5']
                    and item.size == proof['apkBytes'] and not args.recheck_current):
                report.update(state='unchanged', inputSha256=profile['inputSha256'])
                return
            checked(item.version_code >= profile['versionCode'], 'Store reports an older build')
            downloaded = args.work / 'sample.apk'
            report['state'] = 'acquiring'
            download_metadata = acquire(client, target, item.version_code, downloaded)
            apk = downloaded
        print('Checking APK package and publisher', flush=True)
        report['state'] = 'identifying'
        version, name, publisher_sha256 = identity(apk, profile)
        if download_metadata is not None:
            identity_checked(version == download_metadata.version_code, 'APK version code differs from official download metadata')
            identity_checked(name == download_metadata.version, 'APK version name differs from official download metadata')
        report.update(state='analyzing', observedVersionCode=version, publisherSha256=publisher_sha256)
        checked(version >= profile['versionCode'], 'Refusing version downgrade')

        agent_reason = None
        proposed = recipe = None
        if not args.force_agent:
            print('Relocating checked profile operands', flush=True)
            try:
                proposed, recipe = derive(apk, profile, proof, version, name, publisher_sha256=publisher_sha256)
            except Exception as error:
                agent_reason = str(error)
        else:
            agent_reason = 'Agent execution explicitly requested'

        if proposed is None:
            print('Invoking autonomous adaptation agent', flush=True)
            report['agentUsed'] = True
            modified_repo = True
            report['agent'] = run_agent(apk, version, name, agent_reason, args.work / 'agent')
            # Reload whatever the agent updated and run full independent verification.
            recipe = json.loads(recipe_path.read_text())
            source_file = ROOT / 'profiles/vd' / f"client-{name}-{version}-research.json"
            checked(source_file.is_file(), 'Agent did not produce source profile: ' + source_file.name)
            proposed = json.loads(source_file.read_text())
            checked(proposed['versionCode'] == version and proposed['appVersion'] == name,
                    'Agent source profile version mismatch')
            print('Running full repository verification after agent changes', flush=True)
            subprocess.run(['./scripts/verify.sh'], cwd=ROOT, check=True)
        else:
            next_baseline = baseline(apk, proposed)
            modified_repo = True
            source_file = ROOT / 'profiles/vd' / f"client-{proposed['appVersion']}-{proposed['versionCode']}-research.json"
            for path, value in ((source_file, proposed), (recipe_path, recipe),
                                (ROOT / 'profiles/vd/adaptation-baseline.json', next_baseline)):
                path.write_text(json.dumps(value, indent=2) + '\n')

        report['state'] = 'validating'
        print('Running reference and JVM differential checks', flush=True)
        differential = verify_candidate(apk, proposed, recipe, args.work)
        patch = export_git_patch()
        if patch.strip():
            (args.output / 'changes.patch').write_text(patch, encoding='utf-8')
        commit_message = (f"feat(vd): adapt build {version}"
                          if proposed['inputSha256'] != profile['inputSha256']
                          else f"fix(vd): refresh recipe for build {version}")
        report.update(
            state='verified',
            inputSha256=proposed['inputSha256'],
            recipeSha256=fingerprint(canonical_recipe(recipe)),
            versionCode=version,
            commitMessage=commit_message,
            allAssembliesEqual=differential['allAssembliesEqual'],
        )
    except Exception as error:
        report.update(failedStage=report['state'], state='failed',
                      reason=str(error) if isinstance(error, (InputIdentityError, MetadataObservationError))
                      else type(error).__name__ + ': ' + str(error)[:400])
        if isinstance(error, MetadataObservationError):
            report['observation'] = error.diagnostic()
        raise
    finally:
        if modified_repo:
            restore_worktree()
        dump(args.output / 'report.json', report)
        print(json.dumps({k: report[k] for k in ('state', 'observedVersionCode', 'agentUsed') if k in report}))
        shutil.rmtree(args.work, ignore_errors=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('Adaptation stopped: ' + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
