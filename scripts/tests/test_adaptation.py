"""No licensed binary is required for boundary tests; replay is opt-in."""
import copy
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import unittest
import zipfile
from unittest.mock import Mock, patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/adaptation'))
import policy
import observation
DEPS = all(importlib.util.find_spec(m) for m in ('capstone', 'dnfile', 'dncil', 'elftools', 'lz4'))


class MetadataObservation(unittest.TestCase):
    def test_empty_business_response_recovers_without_changing_identity(self):
        client, target, auth = Mock(), object(), object()
        expected = SimpleNamespace(version_code=10709)
        client.download_info.side_effect = [ValueError('invalid PICO response'), expected]
        sleep, report = Mock(), Mock()
        self.assertIs(observation.download_info(client, target, auth, sleep=sleep, report=report), expected)
        self.assertEqual(client.download_info.call_args_list, [((target, auth),), ((target, auth),)])
        sleep.assert_called_once_with(1)
        self.assertEqual(json.loads(report.call_args.args[0])['category'], 'incomplete_metadata')

    def test_exhausted_observation_is_failure_not_unchanged(self):
        client, sleep, report = Mock(), Mock(), Mock()
        client.download_info.side_effect = ValueError('PICO returned incomplete APK metadata')
        with self.assertRaises(observation.MetadataObservationError) as raised:
            observation.download_info(client, None, None, sleep=sleep, report=report)
        self.assertEqual(raised.exception.diagnostic(), {'category': 'incomplete_metadata', 'attempts': 3})
        self.assertEqual(client.download_info.call_count, 3)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 2])

    def test_bad_json_and_numeric_service_code_are_retryable(self):
        client = Mock()
        client.download_info.side_effect = [json.JSONDecodeError('bad', 'secret response', 0),
                                           ValueError('PICO download info failed: 1104'), 'ready']
        report = Mock()
        self.assertEqual(observation.download_info(client, None, None, sleep=Mock(), report=report), 'ready')
        events = [json.loads(c.args[0]) for c in report.call_args_list]
        self.assertEqual(events[0]['category'], 'invalid_json')
        self.assertEqual(events[1]['serviceCode'], 1104)
        self.assertNotIn('secret response', str(report.call_args_list))

    def test_wrong_package_never_retries(self):
        client, sleep = Mock(), Mock()
        client.download_info.side_effect = ValueError('PICO returned an unexpected download package')
        with self.assertRaisesRegex(observation.MetadataObservationError, 'unexpected_package'):
            observation.download_info(client, None, None, sleep=sleep)
        self.assertEqual(client.download_info.call_count, 1)
        sleep.assert_not_called()

    def test_transport_budget_is_not_multiplied_and_secrets_are_not_logged(self):
        for error in (RuntimeError('request failed https://example.test/?token=SECRET'),
                      ValueError('unrecognized response SECRET'), OSError('SECRET')):
            with self.subTest(error_type=type(error).__name__):
                client, sleep, report = Mock(), Mock(), Mock()
                client.download_info.side_effect = error
                with self.assertRaises(observation.MetadataObservationError) as raised:
                    observation.download_info(client, None, None, sleep=sleep, report=report)
                self.assertNotIn('SECRET', str(raised.exception))
                self.assertNotIn('SECRET', json.dumps(raised.exception.diagnostic()))
                self.assertEqual(client.download_info.call_count, 1)
                sleep.assert_not_called()
                report.assert_not_called()

    def test_invalid_budget_does_not_query(self):
        client = Mock()
        for budget in (0, 4, True):
            with self.assertRaises(ValueError):
                observation.download_info(client, None, None, attempts=budget)
        client.download_info.assert_not_called()

    @unittest.skipUnless(importlib.util.find_spec('pico_store_lab'), 'requires PICO SDK')
    def test_old_review_is_not_reused_after_the_adaptation_code_changes(self):
        import watch
        metadata = {'versionCode': 10722}
        report = {'state': 'review-required', 'baseCommit': 'old', 'observedMetadata': metadata}
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as archive:
            archive.writestr('report.json', json.dumps(report))
        artifacts = {'artifacts': [{'expired': False, 'size_in_bytes': 100, 'id': 1, 'workflow_run': {'id': 2}}]}
        run = {'path': '.github/workflows/adapt-vd.yml', 'head_branch': 'main'}
        def invoke(args, **kwargs):
            if '/actions/artifacts?name=' in args[-1]: return json.dumps(artifacts)
            if '/actions/runs/' in args[-1]: return json.dumps(run)
            return buffer.getvalue()
        with patch.dict(os.environ, {'GH_TOKEN': 'test', 'GITHUB_REPOSITORY': 'example/repo'}), \
                patch('watch.subprocess.check_output', side_effect=invoke):
            self.assertTrue(watch.previous_review(metadata, 'old'))
            self.assertFalse(watch.previous_review(metadata, 'new'))

    @unittest.skipUnless(importlib.util.find_spec('pico_store_lab'), 'requires PICO SDK')
    def test_failed_watch_retains_safe_report_and_exits_as_failure(self):
        import tempfile
        import watch
        with tempfile.TemporaryDirectory() as temp, \
                patch.dict(os.environ, {'PICO_AUTH_JSON': '{"x_tt_token":"PRIVATE"}'}), \
                patch('watch.PicoStoreClient') as client, \
                patch('watch.download_info', side_effect=observation.MetadataObservationError('service_rejected', 3, 1104)), \
                patch('sys.argv', ['watch.py', '--output', str(Path(temp) / 'result')]):
            with self.assertRaises(observation.MetadataObservationError):
                watch.main()
            text = (Path(temp) / 'result/report.json').read_text()
            report = json.loads(text)
            self.assertEqual(report['state'], 'failed')
            self.assertEqual(report['failedStage'], 'observing')
            self.assertEqual(report['observation']['serviceCode'], 1104)
            self.assertNotIn('PRIVATE', text)
            client.assert_called_once()

    @unittest.skipUnless(importlib.util.find_spec('pico_store_lab'), 'requires PICO SDK')
    def test_watch_stops_immediately_on_session_or_entitlement_rejection_and_accepts_global_region(self):
        import tempfile
        import watch
        client = Mock()
        client.download_info.side_effect = ValueError('PICO download info failed: 110001')
        with (tempfile.TemporaryDirectory() as temp,
                patch.dict(os.environ, {'PICO_AUTH_JSON': '{"uid":"1","cookies":{"sid_tt":"PRIVATE"},"region":"global"}'}),
                patch('watch.PicoStoreClient', return_value=client),
                patch('sys.argv', ['watch.py', '--output', str(Path(temp) / 'result')])):
            with self.assertRaises(observation.MetadataObservationError):
                watch.main()
            text = (Path(temp) / 'result/report.json').read_text()
            report = json.loads(text)
            self.assertEqual(client.download_info.call_count, 1)
            self.assertEqual(report['observation'], {'category': 'session_or_entitlement', 'attempts': 1, 'serviceCode': 110001})
            self.assertIn('renew PICO_AUTH_JSON', report['reason'])
            self.assertNotIn('PRIVATE', text)

    @unittest.skipUnless(importlib.util.find_spec('pico_store_lab'), 'requires PICO SDK')
    def test_configure_secrets_strips_region_and_rejects_expired_session(self):
        import dataclasses
        import tempfile
        import configure_secrets
        models = {'providers': {'gpt-kanglives': {
            'baseUrl': 'https://gpt.kanglives.top/v1', 'api': 'openai-completions', 'apiKey': 'test-key'}}}
        @dataclasses.dataclass
        class AuthWithRegion:
            uid: str = '42'
            x_tt_token: str = ''
            cookies: dict = dataclasses.field(default_factory=lambda: {'sessionid': 'SECRET'})
            region: str = 'global'
        with tempfile.TemporaryDirectory() as temp:
            models_path = Path(temp) / 'models.json'
            models_path.write_text(json.dumps(models))
            client = Mock()
            client.download_info.return_value = SimpleNamespace(version_code=10728)
            with (patch('configure_secrets.load', return_value=AuthWithRegion()),
                    patch('configure_secrets.PicoStoreClient', return_value=client),
                    patch('configure_secrets.subprocess.run') as gh_set,
                    patch('builtins.print'),
                    patch('sys.argv', ['configure_secrets.py', '--models', str(models_path)])):
                configure_secrets.main()
            uploaded = {c.args[0][3]: json.loads(c.kwargs['input'].decode()) if c.args[0][3] == 'PICO_AUTH_JSON' else c.kwargs['input'].decode()
                        for c in gh_set.call_args_list}
            self.assertEqual(uploaded['KANGLIVES_API_KEY'], 'test-key')
            self.assertEqual(uploaded['PICO_AUTH_JSON'], {'uid': '42', 'x_tt_token': '', 'cookies': {'sessionid': 'SECRET'}})

            client.download_info.side_effect = ValueError('PICO download info failed: 110001')
            with (patch('configure_secrets.load', return_value=AuthWithRegion()),
                    patch('configure_secrets.PicoStoreClient', return_value=client),
                    patch('configure_secrets.subprocess.run') as gh_set,
                    patch('sys.argv', ['configure_secrets.py', '--models', str(models_path)])):
                with self.assertRaises(SystemExit) as exited:
                    configure_secrets.main()
                self.assertIn('110001', str(exited.exception))
                gh_set.assert_not_called()


@unittest.skipUnless(DEPS, 'requires pinned adaptation dependencies')
class InputIdentity(unittest.TestCase):
    def test_certificate_literal_is_selected_by_the_current_apk_signer(self):
        import analysis
        from dncil.clr.token import StringToken
        certificate = b'current-signer'
        pe = SimpleNamespace(net=SimpleNamespace(user_strings=SimpleNamespace(
            get=lambda _: SimpleNamespace(value=certificate.hex()))))
        instruction = SimpleNamespace(opcode=SimpleNamespace(name='ldstr'), operand=StringToken(0x70000001))
        with patch('analysis.dnfile.dnPE', return_value=pe), \
                patch('analysis.method', return_value=(None, SimpleNamespace(instructions=[instruction]))):
            self.assertEqual(analysis.embedded_signer(b'image', {}, hashlib.sha256(certificate).hexdigest()), certificate)
            with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
                analysis.embedded_signer(b'image', {}, '0' * 64)

    def test_tool_version_is_not_selected_from_runner_preinstalls(self):
        import tempfile
        from run import tool
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {'ANDROID_HOME': temp}):
            root = Path(temp) / 'build-tools'
            for version in ('36.0.0', '37.0.0'):
                (root / version).mkdir(parents=True)
                (root / version / 'apksigner').touch()
            self.assertEqual(tool('apksigner'), str(root / '36.0.0/apksigner'))
            (root / '36.0.0/apksigner').unlink()
            with self.assertRaisesRegex(ValueError, '36.0.0 is missing'):
                tool('apksigner')

    def test_identity_errors_are_specific_and_do_not_echo_tool_output(self):
        from run import identity, InputIdentityError
        profile = {'package': 'VirtualDesktop.Android', 'managedSigner': {'originalCertificateSha256': 'a' * 64}}
        package = "package: name='VirtualDesktop.Android' versionCode='10709' versionName='1.34.22.0'\n"
        certificate = 'Signer #1 certificate SHA-256 digest: ' + 'a' * 64 + '\n'
        with patch('run.tool', side_effect=lambda name: name), patch('run.subprocess.run') as process:
            process.side_effect = [SimpleNamespace(stdout=package), SimpleNamespace(stdout=certificate)]
            self.assertEqual(identity(Path('sample.apk'), profile), (10709, '1.34.22.0', 'a' * 64))
            process.side_effect = [SimpleNamespace(stdout=package), SimpleNamespace(stdout='Signer #1 certificate SHA-256 digest: ' + 'b' * 64 + '\n')]
            self.assertEqual(identity(Path('sample.apk'), profile), (10709, '1.34.22.0', 'b' * 64))
            process.side_effect = [SimpleNamespace(stdout='untrusted input')]
            with self.assertRaisesRegex(InputIdentityError, '^Cannot parse APK package metadata$'):
                identity(Path('sample.apk'), profile)
            process.side_effect = [SimpleNamespace(stdout=package), SimpleNamespace(stdout='untrusted input')]
            with self.assertRaisesRegex(InputIdentityError, '^Cannot parse APK publisher digest$'):
                identity(Path('sample.apk'), profile)

    def test_agent_native_only_candidate_reaches_the_trusted_compiler(self):
        from run import agent_candidate
        anchor = {'method': 'InputSystem::.ctor', 'low': '0x1000', 'high': '0x1004', 'compare': '0x1008'}
        selected = {'disposition': 'equivalent', 'anchors': [anchor], 'managedMappings': []}
        apk, profile, proof, work = Path('input'), {}, {}, Path('work')
        with patch('run.diagnostic', return_value={'native': []}), patch('run.run_agent', return_value=selected), \
                patch('run.derive', return_value=('source', 'recipe')) as compile_candidate:
            agent, result = agent_candidate(apk, profile, proof, 10722, '1.34.25.0', work, 'ambiguous')
            self.assertEqual(agent, selected)
            self.assertEqual(result, ('source', 'recipe'))
            compile_candidate.assert_called_once_with(apk, profile, proof, 10722, '1.34.25.0', [], [anchor], None)

    def test_agent_review_required_cannot_promote_candidate(self):
        from run import agent_candidate
        with patch('run.diagnostic', return_value={}), \
                patch('run.run_agent', return_value={'disposition': 'review-required', 'anchors': [{'method': 'x'}]}), \
                patch('run.derive') as compile_candidate:
            _, result = agent_candidate(Path('input'), {}, {}, 10722, '1', Path('work'), 'ambiguous')
            self.assertIsNone(result)
            compile_candidate.assert_not_called()


class CommitPolicy(unittest.TestCase):
    def test_changed_dex_and_same_version_bytes_can_promote(self):
        import tempfile
        old = json.loads((ROOT / 'profiles/vd/client-1.34.25.0-10722-research.json').read_text())
        previous = json.loads((ROOT / 'profiles/vd/adaptation-baseline.json').read_text())
        source = copy.deepcopy(old)
        source['inputSha256'] = 'a' * 64
        source['managedSigner']['originalCertificateSha256'] = 'd' * 64
        source['managedSignerHashes']['originalJavaHash'] = 123456
        source['managedSignerHashes']['originalX509Hash'] = -456789
        for rule in source['aotSignerHashes']['comparisons']:
            rule['expected'] = 123456 if rule['hash'] == 'java' else -456789
        recipe = {'schema': 1, 'kind': 'checked-integrity-operands', 'profile': copy.deepcopy(source)}
        proof = copy.deepcopy(previous)
        proof['inputSha256'] = source['inputSha256']
        proof['profileSha256'] = policy.fingerprint(source)
        proof['stableEntries']['classes.dex'] = 'b' * 64
        proof['assemblyCount'] += 1
        proof['gates'][0]['sha256'] = 'c' * 64
        report = {'baseCommit': 'commit', 'previousInputSha256': old['inputSha256'],
                  'state': 'verified', 'inputSha256': source['inputSha256'],
                  'allAssembliesEqual': True, 'onlyIntegrityConstantsChanged': True}
        for name, value in [('source', source), ('recipe', recipe), ('baseline', proof)]:
            report[name + 'Sha256'] = policy.fingerprint(value)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            for name, value in [('source', source), ('recipe', recipe), ('baseline', proof), ('report', report)]:
                (directory / (name + '.json')).write_text(json.dumps(value))
            self.assertEqual(policy.validate_bundle(directory, old, previous, 'commit')[0], source)
            proof['native'][0]['context'][0][1] = 'tampered'
            (directory / 'baseline.json').write_text(json.dumps(proof))
            report['baselineSha256'] = policy.fingerprint(proof)
            (directory / 'report.json').write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, 'context digest'):
                policy.validate_bundle(directory, old, previous, 'commit')

    def test_only_relocation_fields_may_change(self):
        old = json.loads((ROOT / 'profiles/vd/client-1.34.22.0-research.json').read_text())
        new = json.loads((ROOT / 'profiles/vd/client-1.34.22.0-10709-research.json').read_text())
        self.assertEqual(policy.invariant_profile(old), policy.invariant_profile(new))
        for key in ('outputPackage', 'recipe', 'package'):
            changed = copy.deepcopy(new); changed[key] = 'untrusted'
            self.assertNotEqual(policy.invariant_profile(old), policy.invariant_profile(changed))
        renamed = copy.deepcopy(new)
        renamed['managedSignerHashes']['methods'][2]['method'] = '<GetHasValidIdentityAsync>b__475_0'
        renamed['aotSignerHashes']['comparisons'][2]['method'] = 'UserSettings::<GetHasValidIdentityAsync>b__475_0'
        self.assertEqual(policy.invariant_profile(old), policy.invariant_profile(renamed))
        renamed['managedSignerHashes']['methods'][2]['method'] = 'AlwaysTrue'
        self.assertNotEqual(policy.invariant_profile(old), policy.invariant_profile(renamed))
        renamed['aotSignerHashes']['comparisons'][2]['method'] = 'UserSettings::AlwaysTrue'
        self.assertEqual(policy.invariant_profile(old), policy.invariant_profile(renamed))
        changed = copy.deepcopy(new)
        changed['managedSignerHashes']['methods'][0]['count'] = 0
        self.assertNotEqual(policy.invariant_profile(old), policy.invariant_profile(changed))
        changed = copy.deepcopy(new)
        changed['libraries'][changed['managedLoaderIntegrity']['library']]['sha256'] = 'f' * 64
        changed['managedLoaderIntegrity']['expectedBytes'] += 8
        changed['managedLoaderIntegrity']['expectedMd5Base64'] = 'updated'
        self.assertEqual(policy.invariant_profile(old), policy.invariant_profile(changed))

    def test_stale_and_unverified_results_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'report.json').write_text(json.dumps({'baseCommit': 'a', 'previousInputSha256': 'x', 'state': 'review-required'}))
            with self.assertRaisesRegex(ValueError, 'Stale'):
                policy.validate_bundle(path, {'inputSha256': 'x'}, {}, 'b')
            with self.assertRaisesRegex(ValueError, 'Unverified'):
                policy.validate_bundle(path, {'inputSha256': 'x'}, {}, 'a')

    def test_unchanged_cannot_smuggle_files(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / 'report.json').write_text(json.dumps({'baseCommit': 'a', 'previousInputSha256': 'x', 'inputSha256': 'x', 'state': 'unchanged'}))
            self.assertIsNone(policy.validate_bundle(path, {'inputSha256': 'x'}, {}, 'a'))
            (path / 'payload.sh').write_text('bad')
            with self.assertRaises(ValueError):
                policy.validate_bundle(path, {'inputSha256': 'x'}, {}, 'a')


@unittest.skipUnless(DEPS, 'requires pinned adaptation dependencies')
class NativeLocator(unittest.TestCase):
    def setUp(self):
        import analysis
        self.module = analysis
        self.rule = {'method': 'Test::.ctor', 'expected': 1778352252, 'low': '0x1000', 'high': '0x1004', 'compare': '0x1008'}
        words = [0xd503201f] * 40
        words[12:15] = [0x52800008 | ((self.rule['expected'] & 65535) << 5),
                        0x72a00008 | ((self.rule['expected'] >> 16) << 5), 0x6b08001f]
        self.code = struct.pack('<40I', *words)

    def test_context_not_nearest_offset(self):
        found = self.module.candidates(self.code, 0x8000, self.rule)
        self.assertEqual([x['low'] for x in found], ['0x8030'])
        doubled = self.module.candidates(self.code * 2, 0x8000, self.rule)
        self.assertEqual(len(doubled), 2)
        self.assertEqual(doubled[0]['contextSha256'], doubled[1]['contextSha256'])

    def test_modified_comparison_is_not_a_candidate(self):
        changed = bytearray(self.code); struct.pack_into('<I', changed, 56, 0x6b09001f)
        self.assertEqual(self.module.candidates(changed, 0x8000, self.rule), [])

    def test_changed_registers_and_instruction_spacing_are_located(self):
        value, reg = self.rule['expected'], 12
        words = [0xd503201f] * 40
        words[12] = 0x52800000 | ((value & 65535) << 5) | reg
        words[15] = 0x72a00000 | (((value >> 16) & 65535) << 5) | reg
        words[19] = 0x6b00001f | (reg << 16) | (6 << 5)
        found = self.module.candidates(struct.pack('<40I', *words), 0x8000, self.rule)
        self.assertEqual([(x['low'], x['high'], x['compare']) for x in found],
                         [('0x8030', '0x803c', '0x804c')])

    def test_gate_branch_polarity_changes_fingerprint(self):
        changed = bytearray(self.code); struct.pack_into('<I', changed, 60, 0x54000041)
        self.assertNotEqual(self.module.candidates(changed, 0x8000, self.rule)[0]['contextSha256'],
                            self.module.candidates(self.code, 0x8000, self.rule)[0]['contextSha256'])

    def test_unique_changed_context_is_relocated_without_a_model(self):
        anchor = self.module.candidates(self.code, 0x8000, self.rule)[0]
        anchor['context'] = self.module.native_context(self.code, 0x8000, int(anchor['low'], 16))
        changed = bytearray(self.code)
        struct.pack_into('<I', changed, 60, 0x54000041)
        match = self.module.locate_native(changed, 0x8000, self.rule, anchor)
        self.assertEqual(match['low'], '0x8030')
        self.assertNotEqual(match['contextSha256'], anchor['contextSha256'])

    def test_equally_good_changed_candidates_do_not_choose_an_arbitrary_offset(self):
        anchor = self.module.candidates(self.code, 0x8000, self.rule)[0]
        anchor['context'] = self.module.native_context(self.code, 0x8000, int(anchor['low'], 16))
        changed = bytearray(self.code)
        struct.pack_into('<I', changed, 60, 0x54000041)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.module.locate_native(changed * 2, 0x8000, self.rule, anchor)

    def test_legacy_baseline_with_no_context_keeps_exact_match_support(self):
        anchor = self.module.candidates(self.code, 0x8000, self.rule)[0]
        self.assertEqual(self.module.locate_native(self.code, 0x8000, self.rule, anchor)['low'], '0x8030')
        changed = bytearray(self.code)
        struct.pack_into('<I', changed, 60, 0x54000041)
        with self.assertRaisesRegex(ValueError, 'no reference context'):
            self.module.locate_native(changed, 0x8000, self.rule, anchor)

    def test_agent_candidate_must_be_a_real_matching_instruction_sequence(self):
        anchor = self.module.candidates(self.code, 0x8000, self.rule)[0]
        candidates = self.module.candidates(self.code * 2, 0x8000, self.rule)
        choice = {'method': self.rule['method'], **{k: candidates[1][k] for k in ('low', 'high', 'compare')}}
        self.assertEqual(self.module.locate_native(self.code * 2, 0x8000, self.rule, anchor, choice)['low'], candidates[1]['low'])
        choice['compare'] = '0x8000'
        with self.assertRaisesRegex(ValueError, 'not present'):
            self.module.locate_native(self.code * 2, 0x8000, self.rule, anchor, choice)

    def test_managed_method_range_disambiguates_identical_native_patterns(self):
        anchor = self.module.candidates(self.code, 0x8000, self.rule)[0]
        found = self.module.candidates(self.code * 2, 0x8000, self.rule)
        second = int(found[1]['low'], 16)
        result = self.module.locate_native(self.code * 2, 0x8000, self.rule, anchor,
                                           method_range=(second - 16, second + 20))
        self.assertEqual(result['low'], found[1]['low'])
        outside = {'method': self.rule['method'], **{k: found[0][k] for k in ('low', 'high', 'compare')}}
        with self.assertRaisesRegex(ValueError, 'not present'):
            self.module.locate_native(self.code * 2, 0x8000, self.rule, anchor, outside,
                                      (second - 16, second + 20))


@unittest.skipUnless(DEPS, 'requires pinned adaptation dependencies')
class MonoAotCallTable(unittest.TestCase):
    def test_forward_and_backward_arm64_entries(self):
        from mono_aot import decode_call_table
        def branch(source, target):
            return 0x94000000 | (((target - source) // 4) & 0x03ffffff)
        table = struct.pack('<III', branch(0x8000, 0x8100), branch(0x8004, 0x7f00), 0xd503201f)
        self.assertEqual(decode_call_table(table, 0x8000, 0x7e00, 0x8200), [0x8100, 0x7f00, None])
        self.assertEqual(decode_call_table(table, 0x8000, 0x8000, 0x8200), [0x8100, None, None])
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            decode_call_table(b'\x01', 0x8000, 0, 0xffff)


@unittest.skipUnless(DEPS and os.environ.get('VD_REPLAY_OLD_APK') and os.environ.get('VD_REPLAY_NEW_APK'), 'requires two retained VD inputs')
class HistoricalReplay(unittest.TestCase):
    def test_10703_to_10709_matches_reviewed_recipe(self):
        from analysis import baseline, derive
        from compile import compile_recipe
        old = json.loads((ROOT / 'profiles/vd/client-1.34.22.0-research.json').read_text())
        proof = baseline(Path(os.environ['VD_REPLAY_OLD_APK']), old)
        source, recipe = derive(Path(os.environ['VD_REPLAY_NEW_APK']), old, proof, 10709, '1.34.22.0')
        self.assertEqual(source, json.loads((ROOT / 'profiles/vd/client-1.34.22.0-10709-research.json').read_text()))
        expected = compile_recipe(Path(os.environ['VD_REPLAY_NEW_APK']), source)
        self.assertEqual(recipe, expected)
        proof['gates'][0]['sha256'] = '0' * 64
        self.assertEqual(derive(Path(os.environ['VD_REPLAY_NEW_APK']), old, proof, 10709, '1.34.22.0'), (source, recipe))

    def test_compiler_callback_rename_requires_unique_method(self):
        from analysis import baseline, derive, fingerprint
        old = json.loads((ROOT / 'profiles/vd/client-1.34.22.0-10709-research.json').read_text())
        proof = baseline(Path(os.environ['VD_REPLAY_NEW_APK']), old)
        actual = old['managedSignerHashes']['methods'][2]['method']
        previous = '<GetHasValidIdentityAsync>b__473_0'
        old['managedSignerHashes']['methods'][2]['method'] = previous
        old['aotSignerHashes']['comparisons'][2]['method'] = 'UserSettings::' + previous
        proof['profileSha256'] = fingerprint(old)
        proof['gates'][-1]['method'] = previous
        proof['native'][-1]['method'] = 'UserSettings::' + previous
        mapping = [{'oldMethod': previous, 'newMethod': actual}]
        source, recipe = derive(Path(os.environ['VD_REPLAY_NEW_APK']), old, proof, 10709, '1.34.22.0', mapping)
        self.assertEqual(source, json.loads((ROOT / 'profiles/vd/client-1.34.22.0-10709-research.json').read_text()))
        mapping[0]['newMethod'] = 'AlwaysTrue'
        with self.assertRaisesRegex(ValueError, 'Only compiler-numbered'):
            derive(Path(os.environ['VD_REPLAY_NEW_APK']), old, proof, 10709, '1.34.22.0', mapping)


if __name__ == '__main__':
    unittest.main()
