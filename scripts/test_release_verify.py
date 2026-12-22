#!/usr/bin/env python3
"""Hostile-fixture tests, shared-script SHA-256 check, call-site guards, and release.yml parity."""

import hashlib
import json
import os
import re
import stat
import struct
import sys
import tempfile
import textwrap
import unicodedata
import unittest
import zlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / 'scripts'))

import release_verify as rv  # noqa: E402

WORKFLOW_PATH = REPO_ROOT / '.github' / 'workflows' / 'release.yml'
SCRIPT_PATH = REPO_ROOT / 'scripts' / 'release_verify.py'
CONFIG_PATH = REPO_ROOT / 'scripts' / 'release_config.json'

# Reference SHA-256 of the byte-identical shared scripts/release_verify.py across all Android repos.
EXPECTED_RELEASE_VERIFY_SHA256 = 'c2cd1f1834dc25109ccbb64ab7cdb84ada09028e991f2e88b7b357bb3b78d20e'

CONFIG = json.loads(CONFIG_PATH.read_text(encoding='utf-8'))
TAG = 'v0.1.2'
VERSION = '0.1.2'
VERSION_CODE = '3'


def extract_marker_block(text: str, marker: str) -> str:
    pattern = rf'# === BEGIN {marker} ===\n(.*?)\n\s*# === END {marker} ==='
    matches = re.findall(pattern, text, re.S)
    if len(matches) != 1:
        raise AssertionError(f'Expected 1 {marker} block, found {len(matches)}')
    return textwrap.dedent(matches[0]).strip()


def extract_heredoc_body(workflow_text: str, marker: str) -> str:
    heredocs = re.findall(r"<<'PY'\n(.*?)\n[ \t]+PY(?:\n|$)", workflow_text, re.S)
    matches = [textwrap.dedent(h).strip() for h in heredocs if f'# === BEGIN {marker} ===' in h]
    if len(matches) != 1:
        raise AssertionError(f'Expected 1 Python heredoc containing {marker}, found {len(matches)}')
    return matches[0]


def extract_embedded_release_config(workflow_text: str) -> dict:
    m = re.search(
        r'^  RELEASE_CONFIG:\s*\|\n((?:    .*\n)+)',
        workflow_text,
        re.M,
    )
    if not m:
        raise AssertionError('Expected top-level env.RELEASE_CONFIG block in release.yml')
    raw = textwrap.dedent(m.group(1)).strip()
    return json.loads(raw)


def assert_workflow_parity(workflow_text: str, script_text: str, expected_config: dict):
    """Enforce exact parity of RELEASE_CONFIG, all three blocks, and their single-entry call sites."""
    embedded_cfg = extract_embedded_release_config(workflow_text)
    if embedded_cfg != expected_config:
        raise AssertionError('release.yml env.RELEASE_CONFIG drifted from scripts/release_config.json')

    expected_blocks = {
        'INSPECT_UNSIGNED': (
            'import hashlib\n'
            'import json\n'
            'import re\n'
            'import struct\n'
            'import subprocess\n'
            'import sys\n'
            'import unicodedata\n'
            'import xml.etree.ElementTree as ET\n'
            'import zlib\n'
            'from pathlib import Path',
            'run_inspect_unsigned_cli(sys.argv[1:])',
        ),
        'STAGE_DIGESTS': (
            'import hashlib\n'
            'import json\n'
            'import re\n'
            'import sys\n'
            'from pathlib import Path',
            'run_stage_digests_cli(sys.argv[1:])',
        ),
        'VERIFY_SIGNED_EQUIVALENCE': (
            'import hashlib\n'
            'import json\n'
            'import re\n'
            'import sys\n'
            'from pathlib import Path\n'
            'from zipfile import ZipFile',
            'run_verify_signed_equivalence_cli(sys.argv[1:])',
        ),
    }
    for marker, (header_imports, call_line) in expected_blocks.items():
        script_block = extract_marker_block(script_text, marker)
        expected_heredoc = (
            f'{header_imports}\n'
            f'# === BEGIN {marker} ===\n'
            f'{script_block}\n'
            f'# === END {marker} ===\n'
            f'{call_line}'
        )
        actual_heredoc = extract_heredoc_body(workflow_text, marker)
        if actual_heredoc != expected_heredoc:
            raise AssertionError(
                f'release.yml heredoc or call site for {marker} drifted from scripts/release_verify.py'
            )

    aab_sig_base = expected_config.get('aab_sig_base', 'RELEASE')
    if f'-sigfile {aab_sig_base}' not in workflow_text:
        raise AssertionError(f'release.yml must pass `-sigfile {aab_sig_base}` to jarsigner')
    if '--v1-signing-enabled false' not in workflow_text:
        raise AssertionError('release.yml must pass `--v1-signing-enabled false` to apksigner')
    min_sdk = int(expected_config['min_sdk'])
    if min_sdk < 24:
        raise AssertionError(f'min_sdk {min_sdk} < 24 cannot disable v1 APK signatures')
    if f'--min-sdk-version {min_sdk}' not in workflow_text:
        raise AssertionError(f'release.yml must verify APKs with `--min-sdk-version {min_sdk}`')

    # Ensure every configured artifact's output_key is wired from inspect-unsigned -> sign-and-publish.
    for spec in expected_config['artifacts']:
        key = spec['output_key']
        if f'{key}:' not in workflow_text or f'{key}=' not in workflow_text:
            raise AssertionError(f'release.yml missing digest wiring for configured artifact {key}')


def write_zip_entries(path: Path, entries, *, compression=ZIP_DEFLATED):
    with ZipFile(path, 'w', compression=compression) as zf:
        for name, data in entries:
            zf.writestr(name, data)


def build_raw_zip(
    entries,
    *,
    prepend: bytes = b'',
    trailing: bytes = b'',
    gap_before_first: int = 0,
    gap_between: int = 0,
    gap_before_cd: int = 0,
    archive_comment: bytes = b'',
    append_zip64_locator: bool = False,
):
    """Build a raw ZIP byte string with controllable structural anomalies for hostile tests."""
    out = bytearray(prepend)
    if gap_before_first:
        out.extend(b'\x00' * gap_before_first)

    cd = bytearray()
    for idx, spec in enumerate(entries):
        if idx > 0 and gap_between:
            out.extend(b'\x00' * gap_between)
        local_off = len(out)
        name_bytes = spec['name']
        data = spec['data']
        method = spec.get('method', 0)
        flags = spec.get('flags', 0)
        entry_comment = spec.get('entry_comment', b'')
        use_dd = spec.get('use_data_descriptor', False)
        if use_dd:
            flags |= 0x0008
        crc = zlib.crc32(data) & 0xFFFFFFFF
        if method == 8:
            comp_obj = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = comp_obj.compress(data) + comp_obj.flush()
        else:
            comp = data

        cd_crc = spec.get('cd_crc', crc)
        local_name = spec.get('local_name', name_bytes)
        local_method = spec.get('local_method', method)
        local_crc = 0 if use_dd else spec.get('local_crc', cd_crc)
        local_csize = 0 if use_dd else spec.get('local_csize', len(comp))
        local_usize = 0 if use_dd else spec.get('local_usize', len(data))

        out.extend(b'PK\x03\x04')
        out.extend(
            struct.pack(
                '<HHHHHIIIHH',
                20, flags, local_method, 0, 0,
                local_crc, local_csize, local_usize,
                len(local_name), 0,
            )
        )
        out.extend(local_name)
        out.extend(comp)
        if use_dd:
            out.extend(b'PK\x07\x08')
            out.extend(struct.pack('<III', cd_crc, len(comp), len(data)))

        cd.extend(b'PK\x01\x02')
        cd.extend(
            struct.pack(
                '<HHHHHHIIIHHHHHII',
                20, 20, flags, method, 0, 0,
                cd_crc, len(comp), len(data),
                len(name_bytes), 0, len(entry_comment), 0, 0, 0, local_off,
            )
        )
        cd.extend(name_bytes)
        cd.extend(entry_comment)

    if gap_before_cd:
        out.extend(b'\x00' * gap_before_cd)
    cd_off = len(out)
    out.extend(cd)
    if append_zip64_locator:
        out.extend(b'PK\x06\x07' + b'\x00' * 16)
    out.extend(b'PK\x05\x06')
    out.extend(
        struct.pack(
            '<HHHHIIH',
            0, 0, len(entries), len(entries), len(cd), cd_off, len(archive_comment),
        )
    )
    out.extend(archive_comment)
    out.extend(trailing)
    return bytes(out)


def make_valid_unsigned_dist(root: Path, *, tag: str = TAG, config: dict = CONFIG):
    dist = root / 'unsigned-dist'
    dist.mkdir()

    digests_by_key = {}
    lines = []
    for idx, spec in enumerate(config['artifacts']):
        fname = spec['unsigned_name'].format(tag=tag)
        if spec['kind'] == 'aab':
            entries = [
                ('BundleConfig.pb', b'bundle-config'),
                ('base/manifest/AndroidManifest.xml', f'aab-manifest-{idx}'.encode()),
                ('base/dex/classes.dex', f'aab-dex-{spec["output_key"]}'.encode()),
            ]
        else:
            entries = [
                ('AndroidManifest.xml', f'apk-manifest-{idx}'.encode()),
                ('classes.dex', f'apk-dex-{spec["output_key"]}'.encode()),
                ('res/9N.9.png', b'png-upper'),
                ('res/9n.9.png', b'png-lower'),
            ]
        for so in spec['expected_so']:
            entries.append((so, f'\x7fELF-{spec["output_key"]}-{so}'.encode()))
        write_zip_entries(dist / fname, entries)
        h = hashlib.sha256((dist / fname).read_bytes()).hexdigest()
        digests_by_key[spec['output_key']] = h
        lines.append(f'{h}  {fname}\n')
    (dist / 'UNSIGNED_SHA256SUMS.txt').write_text(''.join(lines))
    return dist, digests_by_key


def write_fake_tools(root: Path, *, config: dict = CONFIG, overrides: dict = None):
    overrides = overrides or {}
    apk_specs = {}
    aab_spec = None
    for spec in config['artifacts']:
        fname = spec['unsigned_name'].format(tag=TAG)
        base = dict(
            pkg=spec['app_id'],
            vc=VERSION_CODE,
            vn=VERSION,
            debug='false',
            brand=spec['brand'],
            channel=spec['channel'],
        )
        base.update(overrides.get(spec['output_key'], {}))
        if spec['kind'] == 'apk':
            apk_specs[fname] = base
        else:
            aab_spec = base

    bin_dir = root / 'bin'
    bin_dir.mkdir(exist_ok=True)

    aapt2_lines = [
        '#!/usr/bin/env python3',
        'import os, sys',
        f'SPECS = {apk_specs!r}',
        'cmd = sys.argv[2]',
        'apk = os.path.basename(sys.argv[-1])',
        'spec = SPECS[apk]',
        'if cmd == "badging":',
        '    print(f"package: name=\'{spec[\'pkg\']}\' versionCode=\'{spec[\'vc\']}\' versionName=\'{spec[\'vn\']}\'")',
        '    if spec.get("badging_debuggable"):',
        '        print("application-debuggable")',
        'else:',
        '    print("N: android=http://schemas.android.com/apk/res/android (line=2)")',
        '    print("  E: manifest (line=2)")',
        '    print("    E: application (line=22)")',
        '    if spec.get("debug") is not None:',
        '        print(f"      A: http://schemas.android.com/apk/res/android:debuggable(0x0101000f)={spec[\'debug\']}")',
        '    if spec.get("brand") is not None:',
        '        print("      E: meta-data (line=36)")',
        '        print("        A: http://schemas.android.com/apk/res/android:name(0x01010003)=\\"org.kysecurity.release.brand\\" (Raw: \\"org.kysecurity.release.brand\\")")',
        '        print(f"        A: http://schemas.android.com/apk/res/android:value(0x01010024)=\\"{spec[\'brand\']}\\" (Raw: \\"{spec[\'brand\']}\\")")',
        '    if spec.get("channel") is not None:',
        '        print("      E: meta-data (line=39)")',
        '        print("        A: http://schemas.android.com/apk/res/android:name(0x01010003)=\\"org.kysecurity.release.channel\\" (Raw: \\"org.kysecurity.release.channel\\")")',
        '        print(f"        A: http://schemas.android.com/apk/res/android:value(0x01010024)=\\"{spec[\'channel\']}\\" (Raw: \\"{spec[\'channel\']}\\")")',
    ]
    fake_aapt2 = bin_dir / 'aapt2'
    fake_aapt2.write_text('\n'.join(aapt2_lines) + '\n')
    fake_aapt2.chmod(fake_aapt2.stat().st_mode | stat.S_IEXEC)

    meta_xml = []
    if aab_spec.get('brand') is not None:
        meta_xml.append(
            f'<meta-data android:name="org.kysecurity.release.brand" android:value="{aab_spec["brand"]}" />'
        )
    if aab_spec.get('channel') is not None:
        meta_xml.append(
            f'<meta-data android:name="org.kysecurity.release.channel" android:value="{aab_spec["channel"]}" />'
        )
    debug_attr = f' android:debuggable="{aab_spec["debug"]}"' if aab_spec.get('debug') is not None else ''
    manifest_xml = (
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="{aab_spec["pkg"]}" android:versionCode="{aab_spec["vc"]}" android:versionName="{aab_spec["vn"]}">'
        f'<application{debug_attr}>{"".join(meta_xml)}</application></manifest>'
    )
    fake_java = bin_dir / 'java'
    fake_java.write_text(f"#!/bin/sh\ncat <<'XML'\n{manifest_xml}\nXML\n")
    fake_java.chmod(fake_java.stat().st_mode | stat.S_IEXEC)

    return str(fake_aapt2), str(bin_dir / 'bundletool.jar'), str(bin_dir)


class ReleaseWorkflowParityTest(unittest.TestCase):
    def test_shared_release_verify_script_matches_reference_sha256(self):
        actual = hashlib.sha256(SCRIPT_PATH.read_bytes()).hexdigest()
        self.assertEqual(
            actual,
            EXPECTED_RELEASE_VERIFY_SHA256,
            'scripts/release_verify.py drifted from the shared byte-identical reference hash',
        )

    def test_release_yml_matches_scripts_config_and_single_call_sites(self):
        assert_workflow_parity(WORKFLOW_PATH.read_text(), SCRIPT_PATH.read_text(), CONFIG)

    def test_dropping_fdroid_in_workflow_copy_fails_parity_guard(self):
        wf = WORKFLOW_PATH.read_text()
        script = SCRIPT_PATH.read_text()
        # Mutate 1: drop the last artifact (fdroid) from embedded RELEASE_CONFIG in a copy of release.yml
        mutated_cfg = dict(CONFIG)
        mutated_cfg['artifacts'] = [a for a in CONFIG['artifacts'] if a['channel'] != 'fdroid']
        self.assertLess(len(mutated_cfg['artifacts']), len(CONFIG['artifacts']))
        orig_json = json.dumps(CONFIG, indent=2)
        mutated_json = json.dumps(mutated_cfg, indent=2)
        orig_indented = '\n'.join(f'    {ln}' for ln in orig_json.splitlines())
        mutated_indented = '\n'.join(f'    {ln}' for ln in mutated_json.splitlines())
        mutated_wf = wf.replace(orig_indented, mutated_indented, 1)
        self.assertNotEqual(mutated_wf, wf)
        with self.assertRaises(AssertionError):
            assert_workflow_parity(mutated_wf, script, CONFIG)

        # Mutate 2: replace the post-marker CLI call site with a custom call skipping fdroid
        mutated_call = wf.replace(
            'run_verify_signed_equivalence_cli(sys.argv[1:])',
            "print('skipped')",
        )
        self.assertNotEqual(mutated_call, wf)
        with self.assertRaises(AssertionError):
            assert_workflow_parity(mutated_call, script, CONFIG)

    def test_release_yml_job_boundaries(self):
        wf = WORKFLOW_PATH.read_text()
        sign_section = wf.split('\n  sign-and-publish:\n', 1)[1]
        # Stop before any optional post-publish job (e.g., play-upload) if present.
        if '\n  publish-play:\n' in sign_section:
            sign_section = sign_section.split('\n  publish-play:\n', 1)[0]
        non_comment_lines = '\n'.join(
            ln for ln in sign_section.splitlines() if not ln.lstrip().startswith('#')
        )
        self.assertNotIn('actions/checkout', non_comment_lines)
        self.assertNotIn('bundletool', non_comment_lines.lower())
        self.assertNotIn('aapt2', non_comment_lines.lower())

        insp_section = wf.split('\n  inspect-unsigned:\n', 1)[1].split('\n  sign-and-publish:\n', 1)[0]
        insp_non_comment = '\n'.join(
            ln for ln in insp_section.splitlines() if not ln.lstrip().startswith('#')
        )
        self.assertNotIn('actions/checkout', insp_non_comment)
        self.assertNotIn('environment:', insp_non_comment)
        self.assertNotIn('id-token:', insp_non_comment)
        self.assertIn('contents: read', insp_non_comment)


class CanonicalZipValidatorHostileFixturesTest(unittest.TestCase):
    def _assert_zip_fails(self, raw_bytes: bytes, expected_substr: str, **kwargs):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'hostile.zip'
            p.write_bytes(raw_bytes)
            with self.assertRaises(SystemExit) as cm:
                rv.validate_canonical_zip(p, **kwargs)
            self.assertIn(expected_substr, str(cm.exception))

    def test_valid_data_descriptor_and_aapt2_res_case_names_pass(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'good.zip'
            p.write_bytes(
                build_raw_zip([
                    {'name': b'AndroidManifest.xml', 'data': b'manifest', 'method': 8, 'use_data_descriptor': True},
                    {'name': b'res/9N.9.png', 'data': b'upper', 'method': 0},
                    {'name': b'res/9n.9.png', 'data': b'lower', 'method': 0},
                ])
            )
            names = rv.validate_canonical_zip(p)
            self.assertEqual(names, ['AndroidManifest.xml', 'res/9N.9.png', 'res/9n.9.png'])

    def test_rejects_prepended_trailing_comments_gaps_and_zip64(self):
        base = [{'name': b'a.txt', 'data': b'hello'}, {'name': b'b.txt', 'data': b'world'}]
        self._assert_zip_fails(build_raw_zip(base, prepend=b'JUNK'), 'prepended data')
        self._assert_zip_fails(build_raw_zip(base, trailing=b'TAIL'), 'trailing data')
        self._assert_zip_fails(build_raw_zip(base, archive_comment=b'hi'), 'trailing data or non-empty archive comment')
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'data': b'hi', 'entry_comment': b'note'}]),
            'non-empty ZIP entry comment',
        )
        self._assert_zip_fails(build_raw_zip(base, gap_between=8), 'unexplained gap')
        self._assert_zip_fails(build_raw_zip(base, gap_before_cd=16), 'unexplained gap before Central Directory')
        self._assert_zip_fails(build_raw_zip(base, append_zip64_locator=True), 'ZIP64 EOCD locator')

    def test_rejects_local_central_mismatches_encryption_and_bad_method(self):
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'local_name': b'b.txt', 'data': b'hi'}]),
            'local/central filename mismatch',
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'local_usize': 99, 'data': b'hi'}]),
            'local/central size or CRC header mismatch',
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'local_method': 8, 'method': 0, 'data': b'hi'}]),
            'local/central method mismatch',
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'flags': 0x0001, 'data': b'hi'}]),
            'encrypted ZIP entry',
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'method': 12, 'data': b'hi'}]),
            'unsupported ZIP compression method',
        )

    def test_rejects_unsafe_unicode_and_case_colliding_names(self):
        for bad_name, expected in [
            (b'/etc/passwd', 'absolute ZIP entry name'),
            (b'base/../evil.dex', 'unsafe path segment'),
            (b'base\\evil.dex', 'backslash in ZIP entry name'),
            (b'res/bad\x01name.xml', 'control character'),
        ]:
            with self.subTest(bad_name=bad_name):
                self._assert_zip_fails(build_raw_zip([{'name': bad_name, 'data': b'x'}]), expected)

        self._assert_zip_fails(
            build_raw_zip([
                {'name': b'AndroidManifest.xml', 'data': b'a'},
                {'name': b'androidmanifest.xml', 'data': b'b'},
            ]),
            'case-colliding ZIP entry names',
        )

        nfc = unicodedata.normalize('NFC', 'assets/caf\u00e9.txt').encode('utf-8')
        nfd = unicodedata.normalize('NFD', 'assets/caf\u00e9.txt').encode('utf-8')
        self.assertNotEqual(nfc, nfd)
        self._assert_zip_fails(
            build_raw_zip([{'name': nfc, 'data': b'a'}, {'name': nfd, 'data': b'b'}]),
            'Unicode-colliding ZIP entry names',
        )

    def test_rejects_bad_crc_zip_bomb_and_size_entry_limits(self):
        self._assert_zip_fails(
            build_raw_zip([{'name': b'a.txt', 'data': b'hello', 'cd_crc': 0xDEADBEEF}]),
            'CRC-32 mismatch',
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': b'bomb.bin', 'data': b'\x00' * (256 * 1024), 'method': 8}]),
            'exceeds compression ratio limit',
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': f'f{i}.txt'.encode(), 'data': b'x'} for i in range(5)]),
            'exceeds max ZIP entry count',
            max_entries=4,
        )
        self._assert_zip_fails(
            build_raw_zip([{'name': b'big.bin', 'data': b'x' * 100}]),
            'exceeds uncompressed limit',
            max_entry_bytes=50,
        )


class ReleaseVerifyHostileFixturesTest(unittest.TestCase):
    def _run_inspect(self, dist: Path, aapt2: str, bundletool_jar: str, bin_dir: str):
        old_path = os.environ['PATH']
        os.environ['PATH'] = f'{bin_dir}:{old_path}'
        try:
            return rv.verify_unsigned_dist(dist, TAG, VERSION, VERSION_CODE, CONFIG, aapt2, bundletool_jar)
        finally:
            os.environ['PATH'] = old_path

    def test_clean_end_to_end_pass(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist, digests = make_valid_unsigned_dist(root)
            aapt2, bt, bin_dir = write_fake_tools(root)
            out = self._run_inspect(dist, aapt2, bt, bin_dir)
            self.assertEqual(out, digests)

            staged = root / 'verified-unsigned'
            rv.verify_and_stage_inspected_digests(dist, staged, TAG, CONFIG, digests)

            signed_dir = root / 'release-dist'
            signed_dir.mkdir()
            sig_base = CONFIG.get('aab_sig_base', 'RELEASE')
            for spec in CONFIG['artifacts']:
                src_p = staged / spec['unsigned_name'].format(tag=TAG)
                dst_p = signed_dir / spec['signed_name'].format(tag=TAG)
                if spec['kind'] == 'aab':
                    with ZipFile(src_p) as src, ZipFile(dst_p, 'w') as dst:
                        for info in src.infolist():
                            dst.writestr(info.filename, src.read(info.filename))
                        dst.writestr('META-INF/MANIFEST.MF', b'Manifest-Version: 1.0\n')
                        dst.writestr(f'META-INF/{sig_base}.SF', b'Signature-Version: 1.0\n')
                        dst.writestr(f'META-INF/{sig_base}.RSA', b'PKCS7-SIG')
                else:
                    dst_p.write_bytes(src_p.read_bytes())

            rv.verify_all_signed_release_artifacts(staged, signed_dir, TAG, CONFIG)

    def test_stage_rejects_missing_empty_and_malformed_digests(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist, digests = make_valid_unsigned_dist(root)
            first_key = CONFIG['artifacts'][0]['output_key']
            for label, bad_val, expected_msg in [
                ('empty', '', 'Missing or empty inspected SHA-256 digest'),
                ('short', 'abc123', 'Malformed inspected SHA-256 digest'),
                ('uppercase', digests[first_key].upper(), 'Malformed inspected SHA-256 digest'),
                ('non-hex', 'z' * 64, 'Malformed inspected SHA-256 digest'),
            ]:
                with self.subTest(label=label):
                    bad = dict(digests)
                    bad[first_key] = bad_val
                    staged = root / f'staged-{label}'
                    with self.assertRaises(SystemExit) as cm:
                        rv.verify_and_stage_inspected_digests(dist, staged, TAG, CONFIG, bad)
                    self.assertIn(expected_msg, str(cm.exception))
                    self.assertFalse(staged.exists())

    def test_stage_rejects_extra_file_swapped_files_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist, digests = make_valid_unsigned_dist(root)
            (dist / 'extra.apk').write_bytes(b'extra')
            with self.assertRaises(SystemExit) as cm:
                rv.verify_and_stage_inspected_digests(dist, root / 's1', TAG, CONFIG, digests)
            self.assertIn('Unexpected files', str(cm.exception))
            (dist / 'extra.apk').unlink()

            apks = [a for a in CONFIG['artifacts'] if a['kind'] == 'apk']
            p1 = dist / apks[0]['unsigned_name'].format(tag=TAG)
            p2 = dist / apks[1]['unsigned_name'].format(tag=TAG)
            b1, b2 = p1.read_bytes(), p2.read_bytes()
            p1.write_bytes(b2)
            p2.write_bytes(b1)
            with self.assertRaises(SystemExit) as cm:
                rv.verify_and_stage_inspected_digests(dist, root / 's2', TAG, CONFIG, digests)
            self.assertIn('!= inspected digest', str(cm.exception))
            p1.write_bytes(b1)
            p2.write_bytes(b2)

            outside = root / 'outside.apk'
            outside.write_bytes(b2)
            p2.unlink()
            p2.symlink_to(outside)
            with self.assertRaises(SystemExit) as cm:
                rv.verify_and_stage_inspected_digests(dist, root / 's3', TAG, CONFIG, digests)
            self.assertIn('Expected regular non-symlink file', str(cm.exception))

    def test_inspect_rejects_wrong_brand_channel_debuggable_and_duplicate_zip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dist, _ = make_valid_unsigned_dist(root)
            apk0 = [a for a in CONFIG['artifacts'] if a['kind'] == 'apk'][0]
            apk1 = [a for a in CONFIG['artifacts'] if a['kind'] == 'apk'][1]

            aapt2, bt, bin_dir = write_fake_tools(root, overrides={apk0['output_key']: {'brand': 'wrongbrand'}})
            with self.assertRaises(SystemExit) as cm:
                self._run_inspect(dist, aapt2, bt, bin_dir)
            self.assertIn('wrong brand metadata', str(cm.exception))

            aapt2, bt, bin_dir = write_fake_tools(root, overrides={apk1['output_key']: {'channel': 'wrongchan'}})
            with self.assertRaises(SystemExit) as cm:
                self._run_inspect(dist, aapt2, bt, bin_dir)
            self.assertIn('wrong channel metadata', str(cm.exception))

            for dbg in ('true', '(type 0x12)0xffffffff'):
                aapt2, bt, bin_dir = write_fake_tools(root, overrides={apk0['output_key']: {'debug': dbg}})
                with self.assertRaises(SystemExit) as cm:
                    self._run_inspect(dist, aapt2, bt, bin_dir)
                self.assertIn('android:debuggable enabled', str(cm.exception))

            p0 = dist / apk0['unsigned_name'].format(tag=TAG)
            dup_entries = [('AndroidManifest.xml', b'a'), ('AndroidManifest.xml', b'b')]
            for so in apk0['expected_so']:
                dup_entries.append((so, b'\x7fELF'))
            write_zip_entries(p0, dup_entries)
            lines = []
            for spec in CONFIG['artifacts']:
                fn = spec['unsigned_name'].format(tag=TAG)
                lines.append(f'{hashlib.sha256((dist / fn).read_bytes()).hexdigest()}  {fn}\n')
            (dist / 'UNSIGNED_SHA256SUMS.txt').write_text(''.join(lines))
            aapt2, bt, bin_dir = write_fake_tools(root)
            with self.assertRaises(SystemExit) as cm:
                self._run_inspect(dist, aapt2, bt, bin_dir)
            self.assertIn('duplicate ZIP entries', str(cm.exception))

    def test_signed_equivalence_rejects_tampering_wrong_sigfile_and_v1_on_apk(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            unsigned_apk = root / 'unsigned.apk'
            write_zip_entries(
                unsigned_apk,
                [('AndroidManifest.xml', b'manifest'), ('classes.dex', b'good-dex')],
            )

            tampered = root / 'tampered.apk'
            write_zip_entries(
                tampered,
                [('AndroidManifest.xml', b'manifest'), ('classes.dex', b'EVIL-dex')],
            )
            with self.assertRaises(SystemExit) as cm:
                rv.verify_signed_zip_equivalence(unsigned_apk, tampered, allow_jarsigner_release_sig=False)
            self.assertIn('modified decompressed content of entries', str(cm.exception))

            v1_apk = root / 'v1.apk'
            write_zip_entries(
                v1_apk,
                [
                    ('AndroidManifest.xml', b'manifest'),
                    ('classes.dex', b'good-dex'),
                    ('META-INF/MANIFEST.MF', b'm'),
                    ('META-INF/CERT.SF', b's'),
                    ('META-INF/CERT.RSA', b'r'),
                ],
            )
            with self.assertRaises(SystemExit) as cm:
                rv.verify_signed_zip_equivalence(unsigned_apk, v1_apk, allow_jarsigner_release_sig=False)
            self.assertIn('unexpected added ZIP entries', str(cm.exception))

            wrong_sf_aab = root / 'wrong_sf.aab'
            write_zip_entries(
                wrong_sf_aab,
                [
                    ('AndroidManifest.xml', b'manifest'),
                    ('classes.dex', b'good-dex'),
                    ('META-INF/MANIFEST.MF', b'm'),
                    ('META-INF/OTHER.SF', b's'),
                    ('META-INF/OTHER.RSA', b'r'),
                ],
            )
            with self.assertRaises(SystemExit) as cm:
                rv.verify_signed_zip_equivalence(unsigned_apk, wrong_sf_aab, allow_jarsigner_release_sig=True)
            self.assertIn('unexpected added ZIP entries', str(cm.exception))

            dup_apk = root / 'dup.apk'
            write_zip_entries(
                dup_apk,
                [
                    ('AndroidManifest.xml', b'manifest'),
                    ('classes.dex', b'good-dex'),
                    ('classes.dex', b'good-dex'),
                ],
            )
            with self.assertRaises(SystemExit) as cm:
                rv.verify_signed_zip_equivalence(unsigned_apk, dup_apk, allow_jarsigner_release_sig=False)
            self.assertIn('duplicate ZIP entries', str(cm.exception))


class KyMessagesToolchainPinTest(unittest.TestCase):
    def test_release_workflow_and_script_pin_rust_and_ndk(self):
        wf = (REPO_ROOT / '.github' / 'workflows' / 'release.yml').read_text(encoding='utf-8')
        self.assertIn("toolchain: '1.99.0'", wf)
        self.assertIn("RUST_VERSION: '1.99.0'", wf)
        self.assertIn("NDK_VERSION: '27.3.13750724'", wf)
        self.assertIn('Pkg.Revision = ${NDK_VERSION}', wf)
        self.assertIn('echo "ANDROID_NDK_HOME=${ndk_dir}" >> "$GITHUB_ENV"', wf)
        self.assertIn("KY_REQUIRE_PINNED_TOOLCHAIN: '1'", wf)

        script = (REPO_ROOT / 'scripts' / 'build-vodozemac.sh').read_text(encoding='utf-8')
        self.assertIn('PINNED_RUST_VERSION="1.99.0"', script)
        self.assertIn('PINNED_NDK_VERSION="27.3.13750724"', script)
        self.assertIn('Pkg.Revision = ${PINNED_NDK_VERSION}', script)


if __name__ == '__main__':
    unittest.main()
