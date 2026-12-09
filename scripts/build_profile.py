#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = ["dnfile==0.18.0", "dncil==1.0.2", "lz4==4.4.5", "pyelftools==0.33"]
# ///
"""Package a profile adapter as a separately signed APK; no install or publish."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
from profile_registry import load
from profile_signing import OFFICIAL_CERTIFICATE, apk_signer, certificate_sha256


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--key', required=True)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--recipe', type=Path)
    source.add_argument('--client', type=Path, help='Recompile recipe from a pinned client APK when supported')
    parser.add_argument('--profile-source', type=Path, default=None)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--variant', choices=['debug', 'release'], default='debug')
    parser.add_argument('--development-profile-certificate', type=Path,
                        help='local build only: verify a contributor-owned profile signing certificate')
    parser.add_argument('--built-at', help='UTC build time, e.g. 2026-09-23T12:34:56Z; defaults to current UTC second')
    args = parser.parse_args()

    definition = load(args.key)
    profile_dir = ROOT / 'profiles' / args.key
    built_at = (datetime.strptime(args.built_at, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
                if args.built_at else datetime.now(timezone.utc).replace(microsecond=0))
    version_name = built_at.strftime('%Y-%m-%dT%H:%M:%SZ')
    version_code = int(built_at.timestamp())
    if version_code < 1 or version_code > 2100000000:
        raise ValueError('profile build time is outside Android versionCode range')

    signing = ('PICO_PROFILE_KEYSTORE', 'PICO_PROFILE_KEY_ALIAS', 'PICO_PROFILE_STORE_PASSWORD', 'PICO_PROFILE_KEY_PASSWORD')
    if args.variant == 'release' and not all(os.environ.get(name) for name in signing):
        raise ValueError('Release profile requires all PICO_PROFILE signing variables')

    output = args.output.resolve()
    if output.exists():
        raise ValueError('Profile output must be new; preserve previous build')
    output.mkdir(parents=True)
    try:
        if args.client:
            compiler_path = profile_dir / 'scripts/compile.py'
            if not compiler_path.is_file():
                raise ValueError(f'Profile {args.key} does not support --client compilation')
            sys.path.insert(0, str(compiler_path.parent))
            spec = importlib.util.spec_from_file_location('profile_compile', compiler_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            raw = json.loads((args.profile_source or profile_dir / 'recipe.json').read_text())
            source_profile = raw['profile'] if 'profile' in raw else raw
            recipe = mod.compile_recipe(args.client, source_profile)
        else:
            recipe = json.loads((args.recipe or profile_dir / 'recipe.json').read_text())

        if recipe.get('schema') != 1:
            raise ValueError(f'Invalid {args.key} recipe schema')
        meta = dict(recipe.get('profile') or {})
        if definition['packageMatcher'] == '*':
            meta.setdefault('package', '*')
            meta.setdefault('outputPackage', '*')
        elif meta.get('package') != definition['packageMatcher']:
            raise ValueError(f'Profile package does not match {args.key} manifest')
        meta['profileKey'] = definition['profileKey']
        meta['packageMatcher'] = definition['packageMatcher']
        meta['priority'] = definition['priority']
        meta['profileVersionCode'] = version_code
        recipe['profile'] = meta
        recipe['profileApi'] = 1
        recipe['entryClass'] = definition['entryClass']
        recipe['profileVersionUtc'] = version_name
        recipe['profileVersionCode'] = version_code

        prepared = output / 'profile.json'
        prepared.write_text(json.dumps(recipe, sort_keys=True, separators=(',', ':')) + '\n')
        subprocess.run([
            str(ROOT / 'gradlew'),
            f':profile-{args.key}:assemble' + args.variant.title(),
            f'-PprofileRecipeFile={prepared}',
            f'-PprofileVersionCode={version_code}',
            f'-PprofileVersionName={version_name}',
            '--console=plain',
        ], cwd=ROOT, check=True)

        apk = profile_dir / 'apk/build/outputs/apk' / args.variant / f'profile-{args.key}-{args.variant}.apk'
        if not apk.is_file():
            raise ValueError('Profile APK build is missing')
        if args.variant == 'release' and apk_signer(apk) != certificate_sha256(args.development_profile_certificate or OFFICIAL_CERTIFICATE):
            raise ValueError('Profile APK signer differs from the trusted publisher certificate')
        target = output / f'matrix-profile-{args.key}.apk'
        shutil.copyfile(apk, target)
        print(json.dumps({
            'profile': str(target), 'versionCode': version_code, 'versionName': version_name,
            'sha256': digest(target), 'signed': True, 'installed': False, 'published': False,
        }))
    except Exception:
        shutil.rmtree(output)
        raise


if __name__ == '__main__':
    main()
