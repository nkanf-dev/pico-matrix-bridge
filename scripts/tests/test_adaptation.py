"""Functional tests for VD adaptation, observation, promotion boundaries, and AOT/IL locators."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/adaptation'))
import policy
import observation
import promote

DEPS = all(importlib.util.find_spec(m) for m in ('capstone', 'dnfile', 'dncil', 'elftools', 'lz4'))


class MetadataObservation(unittest.TestCase):
    def test_transient_business_error_recovers_and_auth_rejection_stops_immediately(self):
        client, target, auth = Mock(), object(), object()
        expected = SimpleNamespace(version_code=10733)
        client.download_info.side_effect = [ValueError('invalid PICO response'), expected]
        sleep, report = Mock(), Mock()
        self.assertIs(observation.download_info(client, target, auth, sleep=sleep, report=report), expected)
        sleep.assert_called_once_with(1)

        expired = Mock()
        expired.download_info.side_effect = ValueError('PICO download info failed: 110001')
        with self.assertRaises(observation.MetadataObservationError) as raised:
            observation.download_info(expired, target, auth, sleep=Mock(), report=Mock())
        self.assertEqual(expired.download_info.call_count, 1)
        self.assertEqual(raised.exception.diagnostic(), {'category': 'session_or_entitlement', 'attempts': 1, 'serviceCode': 110001})


class PromotionBoundaries(unittest.TestCase):
    def test_patch_validation_allows_code_and_recipe_updates_but_blocks_protected_paths(self):
        ok_patch = (
            'diff --git a/profiles/vd/code/VdProfile.java b/profiles/vd/code/VdProfile.java\n'
            '--- a/profiles/vd/code/VdProfile.java\n'
            '+++ b/profiles/vd/code/VdProfile.java\n'
            '@@ -1 +1 @@\n-old\n+new\n'
        )
        policy.validate_patch(ok_patch)

        for forbidden in ('.github/workflows/adapt-vd.yml', 'profiles/signing/profile-publisher.pem', 'out/sample.apk'):
            bad = f'diff --git a/{forbidden} b/{forbidden}\n--- a/{forbidden}\n+++ b/{forbidden}\n@@ -1 +1 @@\n-a\n+b\n'
            with self.assertRaises(ValueError):
                policy.validate_patch(bad)

    def test_bundle_validation_accepts_verified_patch_and_unchanged_report(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / 'report.json').write_text(json.dumps({'state': 'unchanged'}))
            report, patch_text = policy.validate_bundle(directory)
            self.assertEqual(report['state'], 'unchanged')
            self.assertIsNone(patch_text)

            (directory / 'report.json').write_text(json.dumps({'state': 'verified'}))
            (directory / 'changes.patch').write_text(
                'diff --git a/profiles/vd/recipe.json b/profiles/vd/recipe.json\n'
                '--- a/profiles/vd/recipe.json\n+++ b/profiles/vd/recipe.json\n@@ -1 +1 @@\n-1\n+2\n'
            )
            report, patch_text = policy.validate_bundle(directory)
            self.assertEqual(report['state'], 'verified')
            self.assertIn('profiles/vd/recipe.json', patch_text)

    def test_release_matching_distinguishes_refreshed_recipe_for_same_apk(self):
        input_sha = 'a' * 64
        old_recipe = '1' * 64
        new_recipe = '2' * 64
        assets = [{'name': 'matrix-profile-vd.apk', 'state': 'uploaded'}, {'name': 'SHA256SUMS', 'state': 'uploaded'}]
        legacy_release = {'draft': False, 'tag_name': 'vd-profile-20261208T015923Z',
                          'body': f'Input APK SHA-256: `{input_sha}`', 'assets': assets}
        tagged_release = {'draft': False, 'tag_name': 'vd-profile-20261208T190000Z',
                          'body': f'Input APK SHA-256: `{input_sha}`\nRecipe SHA-256: `{new_recipe}`', 'assets': assets}
        self.assertFalse(promote.release_matches(legacy_release, input_sha, new_recipe, require_recipe_match=True))
        self.assertTrue(promote.release_matches(legacy_release, input_sha, old_recipe, require_recipe_match=False))
        self.assertFalse(promote.release_matches(tagged_release, input_sha, old_recipe, require_recipe_match=False))
        self.assertTrue(promote.release_matches(tagged_release, input_sha, new_recipe, require_recipe_match=True))


@unittest.skipUnless(DEPS, 'requires pinned adaptation dependencies')
class AnalysisLocators(unittest.TestCase):
    def setUp(self):
        import analysis
        self.module = analysis
        self.rule = {'method': 'Test::.ctor', 'expected': 1778352252, 'low': '0x1000', 'high': '0x1004', 'compare': '0x1008'}
        words = [0xd503201f] * 40
        words[12:15] = [0x52800008 | ((self.rule['expected'] & 65535) << 5),
                        0x72a00008 | ((self.rule['expected'] >> 16) << 5), 0x6b08001f]
        self.code = struct.pack('<40I', *words)

    def test_package_length_check_finder_matches_exact_il_sequence(self):
        from dncil.clr.token import Token
        ref = self.module.reference
        member_rows = [
            SimpleNamespace(Name='get_PackageName', Class=SimpleNamespace(row=SimpleNamespace(TypeNamespace='Android.Content', TypeName='Context'))),
            SimpleNamespace(Name='get_Length', Class=SimpleNamespace(row=SimpleNamespace(TypeNamespace='System', TypeName='String'))),
        ]
        pe = SimpleNamespace(net=SimpleNamespace(mdtables=SimpleNamespace(MemberRef=SimpleNamespace(rows=member_rows), MethodDef=SimpleNamespace(rows=[]), TypeDef=[])))
        def ins(name, operand=None, offset=0):
            return SimpleNamespace(opcode=SimpleNamespace(name=name), operand=operand, offset=offset)
        body = SimpleNamespace(instructions=[
            ins('ldsfld', offset=78),
            ins('callvirt', Token(0x0a000001), offset=83),
            ins('callvirt', Token(0x0a000002), offset=88),
            ins('ldc.i4.s', 22, offset=93),
            ins('ceq', offset=95),
            ins('br.s', offset=97),
        ])
        matches = ref.find_package_length_operands(pe, body, 22)
        self.assertEqual(len(matches), 1)
        self.assertEqual((matches[0][1], matches[0][2], matches[0][3]), ('packageLength8', 0x1f, 1))
        self.assertEqual(ref.find_package_length_operands(pe, body, 24), [])

    def test_native_locator_handles_register_changes_and_method_ranges(self):
        value, reg = self.rule['expected'], 12
        words = [0xd503201f] * 40
        words[12] = 0x52800000 | ((value & 65535) << 5) | reg
        words[15] = 0x72a00000 | (((value >> 16) & 65535) << 5) | reg
        words[19] = 0x6b00001f | (reg << 16) | (6 << 5)
        found = self.module.candidates(struct.pack('<40I', *words), 0x8000, self.rule)
        self.assertEqual([(x['low'], x['high'], x['compare']) for x in found],
                         [('0x8030', '0x803c', '0x804c')])

        anchor = self.module.candidates(self.code, 0x8000, self.rule)[0]
        doubled = self.module.candidates(self.code * 2, 0x8000, self.rule)
        second = int(doubled[1]['low'], 16)
        result = self.module.locate_native(self.code * 2, 0x8000, self.rule, anchor,
                                           method_range=(second - 16, second + 20))
        self.assertEqual(result['low'], doubled[1]['low'])

    def test_mono_aot_call_table_decodes_forward_and_backward_branches(self):
        from mono_aot import decode_call_table
        def branch(source, target):
            return 0x94000000 | (((target - source) // 4) & 0x03ffffff)
        table = struct.pack('<III', branch(0x8000, 0x8100), branch(0x8004, 0x7f00), 0xd503201f)
        self.assertEqual(decode_call_table(table, 0x8000, 0x7e00, 0x8200), [0x8100, 0x7f00, None])


@unittest.skipUnless(DEPS and os.environ.get('VD_REPLAY_OLD_APK') and os.environ.get('VD_REPLAY_NEW_APK'), 'requires two retained VD inputs')
class HistoricalReplay(unittest.TestCase):
    def test_10703_to_10709_matches_reviewed_recipe(self):
        from analysis import baseline, derive
        from compile import compile_recipe
        old = json.loads((ROOT / 'profiles/vd/client-1.34.22.0-research.json').read_text())
        proof = baseline(Path(os.environ['VD_REPLAY_OLD_APK']), old)
        source, recipe = derive(Path(os.environ['VD_REPLAY_NEW_APK']), old, proof, 10709, '1.34.22.0')
        self.assertEqual(source, json.loads((ROOT / 'profiles/vd/client-1.34.22.0-10709-research.json').read_text()))
        self.assertEqual(recipe, compile_recipe(Path(os.environ['VD_REPLAY_NEW_APK']), source))


if __name__ == '__main__':
    unittest.main()
