#!/usr/bin/env python3
"""Apply a verified adaptation patch and dispatch isolated profile signing."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from policy import canonical_recipe, fingerprint, read_json, require, validate_bundle

ROOT = Path(__file__).resolve().parents[2]


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def release_matches(release, input_sha, recipe_sha, require_recipe_match):
    if release.get('draft') or not release.get('tag_name', '').startswith('vd-profile-'):
        return False
    body = release.get('body') or ''
    if f'Input APK SHA-256: `{input_sha}`' not in body:
        return False
    uploaded = {a['name'] for a in release.get('assets', []) if a.get('state') == 'uploaded'}
    if not ({'matrix-profile-vd.apk', 'SHA256SUMS'} <= uploaded):
        return False
    if 'Recipe SHA-256:' in body:
        return f'Recipe SHA-256: `{recipe_sha}`' in body
    return not require_recipe_match


def published(input_sha, recipe_sha, require_recipe_match=True):
    releases = json.loads(command('gh', 'api', f'repos/{os.environ["GITHUB_REPOSITORY"]}/releases?per_page=100'))
    return any(release_matches(r, input_sha, recipe_sha, require_recipe_match) for r in releases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    args = parser.parse_args()
    head = command('git', 'rev-parse', 'HEAD')
    require(command('git', 'ls-remote', 'origin', 'refs/heads/main').split()[0] == head, 'Main changed; retry next run')
    report, patch_text = validate_bundle(args.bundle)
    if patch_text and patch_text.strip():
        patch_file = args.bundle / 'changes.patch'
        subprocess.run(['git', 'apply', '--check', str(patch_file)], cwd=ROOT, check=True)
        subprocess.run(['git', 'apply', str(patch_file)], cwd=ROOT, check=True)
        subprocess.run(['git', 'add', '-A'], cwd=ROOT, check=True)
        message = report.get('commitMessage') or f"feat(vd): adapt build {report.get('versionCode', 'latest')}"
        command('git', '-c', 'user.name=github-actions[bot]',
                '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com',
                'commit', '-m', message)
        command('git', '-c', 'credential.helper=!gh auth git-credential', 'push', 'origin', 'HEAD:main')
        head = command('git', 'rev-parse', 'HEAD')
    current_recipe = read_json(ROOT / 'profiles/vd/recipe.json')
    input_sha = current_recipe['profile']['inputSha256']
    recipe_sha = fingerprint(canonical_recipe(current_recipe))
    if not published(input_sha, recipe_sha, require_recipe_match=(report['state'] == 'verified')):
        command('gh', 'workflow', 'run', 'publish-profile.yml', '--ref', 'main', '-f', 'profile=vd', '-f', f'expected_sha={head}')
        print('Verified profile queued for isolated signing')
    else:
        print('This input already has a published profile')


if __name__ == '__main__':
    main()
