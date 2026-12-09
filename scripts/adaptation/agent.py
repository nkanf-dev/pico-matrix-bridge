"""Run OMP as an autonomous adaptation agent directly inside the repository."""
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
MODEL = 'gpt-kanglives/gpt-6-luna'


def run_agent(apk, version_code, version_name, reason, work):
    key = os.environ.get('KANGLIVES_API_KEY', '')
    if not key:
        raise ValueError('KANGLIVES_API_KEY is missing')
    if work.exists():
        raise ValueError('Agent workspace must be new')
    work.mkdir(parents=True, mode=0o700)
    state = work / 'state'
    state.mkdir(mode=0o700)
    (state / 'models.yml').write_text(json.dumps({'providers': {'gpt-kanglives': {
        'baseUrl': 'https://gpt.kanglives.top/v1', 'api': 'openai-completions',
        'apiKey': 'KANGLIVES_API_KEY', 'models': [{'id': 'gpt-6-luna', 'name': 'GPT-6 Luna',
        'reasoning': True, 'input': ['text'], 'contextWindow': 65536, 'maxTokens': 8192,
        'cost': {'input': 0, 'output': 0, 'cacheRead': 0, 'cacheWrite': 0}}]}}}))
    executable = shutil.which('omp')
    if not executable:
        raise ValueError('Pinned OMP executable is missing')
    # Strip store credentials, GitHub tokens, and signing secrets; keep build/analysis tooling.
    blocked = ('PICO_AUTH_JSON', 'GH_TOKEN', 'GITHUB_TOKEN', 'PICO_PROFILE_KEYSTORE',
               'PICO_PROFILE_KEYSTORE_BASE64', 'PICO_PROFILE_STORE_PASSWORD', 'PICO_PROFILE_KEY_PASSWORD')
    env = {k: v for k, v in os.environ.items() if k not in blocked}
    env.update(
        PI_CODING_AGENT_DIR=str(state),
        KANGLIVES_API_KEY=key,
        VD_SAMPLE_APK=str(Path(apk).resolve()),
        VD_VERSION_CODE=str(version_code),
        VD_VERSION_NAME=str(version_name),
        NO_COLOR='1',
    )
    prompt = (
        f'Adapt Virtual Desktop {version_name} (versionCode {version_code}) in this repository.\n'
        f'The official APK is available read-only at: {Path(apk).resolve()}\n'
        f'Deterministic relocation failed or agent replay was requested with reason: {reason}\n\n'
        'You have full coding, shell, and file tools. Inspect the APK directly (managed DLLs via dnfile/dncil, '
        'AOT ELF via pyelftools/capstone, DEX/manifest as needed) to identify any moved, changed, or newly added '
        'integrity/anti-tamper checks.\n'
        'Make minimal, clean code and recipe updates so the adapted VD runs properly and compiles deterministically:\n'
        f'1. Update or add profiles/vd/client-{version_name}-{version_code}-research.json, profiles/vd/recipe.json, '
        'and profiles/vd/adaptation-baseline.json.\n'
        '2. Update adapter code (profiles/vd/code/, profiles/vd/scripts/, scripts/adaptation/) when upstream adds '
        'or changes checks.\n'
        '3. Run `./scripts/verify.sh` and confirm the updated recipe passes Python + JVM differential verification '
        'against $VD_SAMPLE_APK.\n'
        '4. Never modify `.github/workflows/` or `profiles/signing/`, and remove any temporary files you create.'
    )
    command = [
        executable, '--model', MODEL, '--no-session', '--no-lsp', '--no-pty',
        '--auto-approve', '--no-extensions', '--no-skills', '--no-rules', '--no-title',
        '--max-time', '600', '--mode', 'json', '-p', prompt,
    ]
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=660)
        summary = {'exitCode': result.returncode}
        if result.returncode != 0:
            tail = (result.stderr or result.stdout or '')[-1200:].replace(key, '<redacted>')
            raise RuntimeError(f'OMP adaptation agent failed (exit {result.returncode}): {tail}')
        return summary
    finally:
        shutil.rmtree(work, ignore_errors=True)
