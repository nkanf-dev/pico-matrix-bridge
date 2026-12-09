"""Patch boundary checks and canonical recipe identity for CI promotion."""
import copy
import hashlib
import json
import re
from pathlib import Path

PROTECTED_PREFIXES = ('.github/workflows/', 'profiles/signing/')
MAX_PATCH_BYTES = 2 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def read_json(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size < 512 * 1024, 'Invalid data artifact')
    return json.loads(path.read_text())


def canonical_recipe(recipe):
    clean = copy.deepcopy(recipe)
    for key in ('profileApi', 'entryClass', 'profileVersionUtc', 'profileVersionCode'):
        clean.pop(key, None)
    profile = clean.get('profile')
    if isinstance(profile, dict):
        for key in ('profileKey', 'packageMatcher', 'priority', 'profileVersionCode'):
            profile.pop(key, None)
    return clean


def patch_paths(patch_text):
    paths = []
    for line in patch_text.splitlines():
        if line.startswith('diff --git '):
            match = re.match(r'^diff --git a/(.+) b/(.+)$', line)
            require(match is not None, 'Malformed git diff header')
            paths.extend((match[1], match[2]))
    return sorted(set(paths))


def validate_patch(patch_text):
    require(len(patch_text.encode('utf-8')) <= MAX_PATCH_BYTES, 'Patch exceeds size limit')
    require('GIT binary patch' not in patch_text, 'Binary files cannot be promoted by adaptation CI')
    for path in patch_paths(patch_text):
        require(not path.startswith('/') and '..' not in Path(path).parts, 'Invalid path in patch: ' + path)
        require(not any(path.startswith(prefix) for prefix in PROTECTED_PREFIXES),
                'Adaptation patch cannot modify protected path: ' + path)
        require(not path.endswith(('.apk', '.so', '.dex', '.jar', '.p12', '.jks', '.keystore')),
                'Binary artifact cannot be promoted: ' + path)


def validate_bundle(directory):
    report = read_json(directory / 'report.json')
    files = {p.name for p in directory.iterdir()}
    if report['state'] == 'unchanged':
        require(files == {'report.json'}, 'Invalid unchanged artifact')
        return report, None
    require(report['state'] == 'verified' and files <= {'report.json', 'changes.patch'} and 'report.json' in files,
            'Unverified or unexpected artifact')
    patch_file = directory / 'changes.patch'
    patch_text = patch_file.read_text(encoding='utf-8') if patch_file.is_file() else ''
    if patch_text.strip():
        validate_patch(patch_text)
    return report, patch_text
