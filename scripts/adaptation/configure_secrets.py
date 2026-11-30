#!/usr/bin/env python3
"""Copy existing local credentials to CI without printing or writing cleartext files."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from dataclasses import asdict
from pico_store_lab.client import PicoStoreClient
from pico_store_lab.credentials import load
from pico_store_lab.protocol import PicoAuth, StoreTarget
from observation import MetadataObservationError, auth_payload, download_info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='nkanf-dev/pico-matrix-bridge')
    parser.add_argument('--models', type=Path, default=Path.home() / '.prime/agent/models.json')
    args = parser.parse_args()
    try:
        models = json.loads(args.models.read_text())
    except json.JSONDecodeError:
        raise SystemExit('Use a JSON-formatted PrimeAgent models.json') from None
    provider = models['providers']['gpt-kanglives']
    if provider['baseUrl'].rstrip('/') != 'https://gpt.kanglives.top/v1' or provider['api'] != 'openai-completions':
        raise SystemExit('Provider endpoint/protocol differs from the reviewed CI configuration')
    key = provider['apiKey']
    if key.startswith('!'):
        raise SystemExit('Shell-based secret resolvers are not executed by this helper')
    key = os.environ.get(key, key)
    try:
        payload = auth_payload(asdict(load()))
        download_info(PicoStoreClient(), StoreTarget('3540', 'VirtualDesktop.Android'), PicoAuth(**payload))
    except (MetadataObservationError, ValueError, RuntimeError) as error:
        raise SystemExit(f'{error}; renew the local PICO sign-in before updating CI secrets') from None
    for name, value in [('KANGLIVES_API_KEY', key), ('PICO_AUTH_JSON', json.dumps(payload))]:
        subprocess.run(['gh', 'secret', 'set', name, '--repo', args.repo, '--env', 'vd-adaptation'],
                       input=value.encode(), check=True, stdout=subprocess.DEVNULL)
    print('Updated the two encrypted vd-adaptation environment secrets.')


if __name__ == '__main__':
    main()
