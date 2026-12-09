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

    def test_aot_disable_patches_invalidate_version_and_mvid(self):
        ref = self.module.reference
        mvid = 'FE49F0C4-18EC-46DE-8CF8-6D98EED78C44'
        # Minimal valid ELF64 LE AArch64 with .shstrtab, .strtab, .dynsym, and .rodata
        shstrtab = b'\0.shstrtab\0.strtab\0.dynsym\0.rodata\0'
        strtab = b'\0mono_aot_file_info\0'
        rodata_offset = 0x200
        rodata = struct.pack('<II', 187, 0) + b'\0' * 8 + f'VirtualDesktop.Android.{mvid}\0'.encode('ascii')
        rodata = rodata.ljust(64, b'\0')
        # Elf64_Sym: st_name, st_info, st_other, st_shndx, st_value, st_size
        sym_null = b'\0' * 24
        sym_info = struct.pack('<IBBHQQ', 1, 0x11, 0, 4, 0x1000, 32)
        dynsym = sym_null + sym_info
        shstr_off = 0x100
        strtab_off = shstr_off + len(shstrtab)
        dynsym_off = (strtab_off + len(strtab) + 7) & ~7
        shoff = rodata_offset + len(rodata)
        buf = bytearray(shoff + 5 * 64)
        # ELF64 header
        buf[0:16] = b'\x7fELF\x02\x01\x01' + b'\0' * 9
        struct.pack_into('<HHIQQQIHHHHHH', buf, 16, 3, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 5, 1)
        buf[shstr_off:shstr_off + len(shstrtab)] = shstrtab
        buf[strtab_off:strtab_off + len(strtab)] = strtab
        buf[dynsym_off:dynsym_off + len(dynsym)] = dynsym
        buf[rodata_offset:rodata_offset + len(rodata)] = rodata
        def shdr(idx, name_off, sh_type, flags, addr, off, size, link=0, entsize=0):
            struct.pack_into('<IIQQQQIIQQ', buf, shoff + idx * 64, name_off, sh_type, flags, addr, off, size, link, 0, 8, entsize)
        shdr(1, shstrtab.index(b'.shstrtab'), 3, 0, 0, shstr_off, len(shstrtab))
        shdr(2, shstrtab.index(b'.strtab'), 3, 0, 0, strtab_off, len(strtab))
        shdr(3, shstrtab.index(b'.dynsym'), 11, 2, 0, dynsym_off, len(dynsym), link=2, entsize=24)
        shdr(4, shstrtab.index(b'.rodata'), 1, 2, 0x1000, rodata_offset, len(rodata))
        image = bytes(buf)
        patches = ref.find_aot_disable_patches(image, mvid)
        self.assertEqual(len(patches), 2)
        patched = ref.patch_bytes(image, {'sha256': ref.digest(image), 'patches': patches})
        self.assertEqual(struct.unpack_from('<I', patched, rodata_offset)[0], 0)
        self.assertNotIn(mvid.encode('ascii'), patched)
        self.assertIn(f'VirtualDesktop.Android.{ref.ZERO_GUID}'.encode('ascii'), patched)


@unittest.skipUnless(DEPS and os.environ.get('VD_REPLAY_APK'), 'requires a retained VD APK')
class CurrentBuildCompilation(unittest.TestCase):
    def test_current_recipe_recompiles_from_apk(self):
        from compile import compile_recipe
        shipped = json.loads((ROOT / 'profiles/vd/recipe.json').read_text())
        recompiled = compile_recipe(Path(os.environ['VD_REPLAY_APK']), shipped['profile'])
        self.assertEqual(recompiled, shipped)


if __name__ == '__main__':
    unittest.main()
