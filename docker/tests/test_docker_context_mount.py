"""Inspect container argv without pulling an image or launching a scanner."""

import csv
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import zap_common


class TestDockerContextMount(unittest.TestCase):
    def test_default_image_is_digest_pinned_to_the_upstream_package(self):
        self.assertRegex(zap_common.STANDALONE_ZAP_IMAGE, r'^ghcr\.io/zaproxy/zaproxy@sha256:[0-9a-f]{64}$')

    def test_binds_just_a_snapshot_of_the_selected_regular_file(self):
        with tempfile.TemporaryDirectory(prefix='wirezap, test ') as directory:
            root = Path(directory)
            source = root / 'opening hours, "spring".context'
            source.write_bytes(b'<context>museum</context>')
            sibling = root / 'staff-notes.txt'
            sibling.write_bytes(b'private fixture')
            with patch.object(tempfile, 'tempdir', directory), zap_common.staged_docker_context(source) as snapshot:
                staged = Path(snapshot)
                self.assertEqual(staged.read_bytes(), source.read_bytes())
                self.assertEqual(list(staged.parent.iterdir()), [staged])
                self.assertNotEqual(staged.parent, source.parent)
                if os.name == 'posix':
                    self.assertEqual(stat.S_IMODE(staged.parent.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o444)
                # Replacing the source pathname cannot make Docker bind its parent or a new directory.
                source.unlink()
                source.mkdir()
                (source / 'other-file').write_text('another fixture')
                with patch.object(zap_common.subprocess, 'check_output',
                                  side_effect=[b'', '172.17.0.1', b'fixture', b'']) as command:
                    zap_common.start_docker_zap(zap_common.STANDALONE_ZAP_IMAGE, 8080, [], snapshot)
                commands = [call.args[0] for call in command.call_args_list]
                self.assertIn(['docker', 'pull', zap_common.STANDALONE_ZAP_IMAGE], commands)
                launch, = [args for args in commands if args[:2] in (['docker', 'run'], ['docker', 'create'])]
                self.assertIn(zap_common.STANDALONE_ZAP_IMAGE, launch)
                self.assertNotIn('-v', launch)
                binds = [next(csv.reader([launch[i + 1]])) for i, flag in enumerate(launch) if flag == '--mount']
                self.assertEqual([b for b in binds if 'target=' + zap_common.STANDALONE_CONTEXT_PATH in b],
                                 [['type=bind', 'source=' + snapshot, 'target=' + zap_common.STANDALONE_CONTEXT_PATH,
                                   'readonly']])
                self.assertNotIn('source=' + str(root), [field for mount in binds for field in mount])
                self.assertEqual(staged.read_bytes(), b'<context>museum</context>')
            self.assertFalse(staged.parent.exists())
            self.assertEqual(sibling.read_bytes(), b'private fixture')

    def test_empty_selection_mounts_no_context(self):
        with zap_common.staged_docker_context('') as source:
            self.assertEqual(source, '')
            with patch.object(zap_common.subprocess, 'check_output',
                                  side_effect=[b'', '172.17.0.1', b'fixture', b'']) as command:
                zap_common.start_docker_zap(zap_common.STANDALONE_ZAP_IMAGE, 8080, [], source)
        for call in command.call_args_list:
            self.assertNotIn(zap_common.STANDALONE_CONTEXT_PATH, ' '.join(call.args[0]))

    def test_requires_a_regular_bounded_file_and_cleans_up_failed_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oversize = root / 'large.context'
            with oversize.open('wb') as stream:
                stream.truncate(zap_common._MAX_CONTEXT_BYTES + 1)
            invalid = [root, root / 'absent', oversize]
            if hasattr(os, 'mkfifo'):
                pipe = root / 'pipe'
                os.mkfifo(pipe)
                invalid.append(pipe)
            for path in invalid:
                with self.subTest(path=path), patch.object(tempfile, 'tempdir', directory):
                    with self.assertRaises(OSError), zap_common.staged_docker_context(path):
                        self.fail('Invalid source was staged')
                    self.assertEqual(list(root.glob('wirezap-context-*')), [])
