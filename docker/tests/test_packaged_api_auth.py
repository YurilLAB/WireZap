import io
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import zap_common
from zap_control_profile import protect_profile_config


class TestPackagedApiAuth(unittest.TestCase):
    def test_reused_profile_config_restricted_without_following_links(self):
        with tempfile.TemporaryDirectory() as home:
            profile = Path(home, 'selected')
            args = ['-dir', str(profile)]
            protect_profile_config(args)
            self.assertEqual(0o700, stat.S_IMODE(profile.stat().st_mode))
            config = profile / 'config.xml'
            config.write_text('<config/>')
            config.chmod(0o644)
            protect_profile_config(args)
            self.assertEqual(0o600, stat.S_IMODE(config.stat().st_mode))
            self.assertEqual('<config/>', config.read_text())
            other = config.rename(profile.parent / 'unrelated')
            other.chmod(0o644)
            for link in (lambda: config.symlink_to(other), lambda: os.link(other, config)):
                link()
                with self.assertRaises(OSError):
                    protect_profile_config(args)
                self.assertEqual(0o644, stat.S_IMODE(other.stat().st_mode))
                config.unlink()

    def test_only_the_selected_packaged_default_is_tightened(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release, weekly = [root / name / 'config.xml' for name in ('.ZAP', '.ZAP_D')]
            for config in (release, weekly):
                config.parent.mkdir(mode=0o700)
                config.write_text('<config/>')
                config.chmod(0o644)
            with ZipFile(root / 'zap-weekly.jar', 'w') as jar:
                jar.writestr('META-INF/MANIFEST.MF', 'Implementation-Version: D-2026-12-03\r\n')
            with patch.object(Path, 'home', return_value=root):
                protect_profile_config([], install=root)
            self.assertEqual(0o644, stat.S_IMODE(release.stat().st_mode))
            self.assertEqual(0o600, stat.S_IMODE(weekly.stat().st_mode))

    def test_local_daemon_uses_a_private_key_for_each_cli_invocation(self):
        with zap_common.packaged_api_session() as key:
            args = zap_common.create_start_options('-daemon', 8090, [])
            self.assertEqual('127.0.0.1', args[args.index('-host') + 1])
            self.assertIn('api.disablekey=false', args)
            self.assertIn('api.nokeyforsafeops=false', args)
            self.assertEqual('ERROR', args[args.index('-loglevel') + 1])
            self.assertFalse(key in ' '.join(args))
            keyfile = Path(args[args.index('-configfile') + 1])
            self.assertEqual(0o600, stat.S_IMODE(keyfile.stat().st_mode))
            self.assertEqual(0o700, stat.S_IMODE(keyfile.parent.stat().st_mode))
            self.assertTrue(keyfile.read_text() == 'api.key=' + key + '\n')
            with zap_common.packaged_api_session() as another_key:
                self.assertFalse(another_key == key)
        self.assertFalse(keyfile.exists())

    def test_standalone_installs_the_private_key_before_publishing_the_service(self):
        with zap_common.packaged_api_session() as key, \
                patch('subprocess.check_output', side_effect=[b'', '172.18.0.1', b'cid', b'cid']) as docker, \
                patch('subprocess.run') as copy:
            cid = zap_common.start_docker_zap('test-image', 8090, [], None)
            self.assertEqual('cid', cid)
            args = docker.call_args_list[2].args[0]
            self.assertEqual(['docker', 'create'], args[:2])
            self.assertIn('127.0.0.1:8090:8090', args)
            self.assertIn('umask 077; exec "$@"', args)
            self.assertIn('api.addrs.addr(0).name=172.18.0.1', args)
            self.assertIn('api.addrs.addr(1).name=zap', args)
            self.assertNotIn('api.addrs.addr.name=.*', args)
            self.assertFalse(key in ' '.join(args))
            self.assertEqual(['docker', 'cp', '-a', '-', 'cid:/tmp/'], copy.call_args.args[0])
            archive = io.BytesIO(copy.call_args.kwargs['input'])
            with tarfile.open(fileobj=archive) as tar:
                entry = tar.getmember('wirezap-control.properties')
                self.assertTrue(tar.getmember('wirezap-control-profile.py').isfile())
                self.assertEqual(('wirezap-control.properties', 1000, 1000, 0o600),
                                 (entry.name, entry.uid, entry.gid, entry.mode))
                self.assertTrue(tar.extractfile(entry).read().decode() == 'api.key=' + key + '\n')
            self.assertEqual(['docker', 'start', 'cid'], docker.call_args.args[0])

    def test_standalone_removes_unconfigured_container_without_starting_it(self):
        with zap_common.packaged_api_session(), \
                patch('subprocess.check_output', side_effect=[b'', '172.18.0.1', b'cid']) as docker, \
                patch('subprocess.run', side_effect=[subprocess.CalledProcessError(1, 'cp'), None, None]) as copy:
            with self.assertRaises(subprocess.CalledProcessError):
                zap_common.start_docker_zap('test-image', 8090, [], None)
            self.assertEqual(3, docker.call_count)
            self.assertEqual(['docker', 'rm', '--force', 'cid'], copy.call_args.args[0])
