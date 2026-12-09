#!/usr/bin/env python3
"""Cheap authenticated metadata poll: no SDK build, APK or model invocation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from pico_store_lab.client import PicoStoreClient
from pico_store_lab.protocol import PicoAuth, StoreTarget
from policy import read_json, require
from observation import MetadataObservationError, auth_payload, download_info

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--recheck', action='store_true')
    args = parser.parse_args()
    profile = read_json(ROOT / 'profiles/vd/recipe.json')['profile']
    baseline = read_json(ROOT / 'profiles/vd/adaptation-baseline.json')
    raw = os.environ.get('PICO_AUTH_JSON')
    require(bool(raw), 'PICO session is missing')
    auth = PicoAuth(**auth_payload(raw))
    try:
        info = download_info(PicoStoreClient(), StoreTarget('3540', 'VirtualDesktop.Android'), auth)
    except MetadataObservationError as error:
        args.output.mkdir(parents=True)
        (args.output / 'report.json').write_text(json.dumps({
            'schema': 1, 'state': 'failed', 'failedStage': 'observing',
            'inputSha256': profile['inputSha256'], 'reason': str(error),
            'observation': error.diagnostic(), 'agentUsed': False,
        }, indent=2) + '\n')
        raise
    metadata = {'versionCode': info.version_code, 'md5': info.md5, 'bytes': info.size}
    require(info.version_code >= profile['versionCode'], 'Store offered an older build')
    changed = (info.version_code != profile['versionCode'] or info.md5 != baseline['apkMd5'] or info.size != baseline['apkBytes'])
    state = 'pending' if changed or args.recheck else 'unchanged'
    report = {'schema': 1, 'state': state, 'inputSha256': profile['inputSha256'],
              'observedVersionCode': info.version_code, 'observedMetadata': metadata, 'agentUsed': False}
    args.output.mkdir(parents=True)
    (args.output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
            out.write(f'state={state}\n')
    print(json.dumps({'state': state, 'versionCode': info.version_code}))


if __name__ == '__main__':
    try:
        main()
    except MetadataObservationError as error:
        print(str(error))
        raise SystemExit(1)
    except Exception as error:
        print('Metadata observation failed: ' + type(error).__name__ + '; check the PICO session, ownership and official service availability')
        raise SystemExit(1)
