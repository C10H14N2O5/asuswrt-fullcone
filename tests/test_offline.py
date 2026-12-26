"""Offline checks using locally administered, fictional MACs and no live router."""
import contextlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import build
import inventory


def fake_mac(n):
    return ":".join(["02", "00", "00", "00", "00", f"{n:02X}"])


FIRST, SECOND = fake_mac(1), fake_mac(2)
SAMPLE = f"""__DEVICE__
TX-AX6000
192.168.50.1
255.255.255.0
br0
1
__ARP__
192.168.50.41 {FIRST}
__NEIGH__
192.168.50.41 {FIRST} REACHABLE
__DHCP__
0 {FIRST} 192.168.50.41 laptop
0 {SECOND} 192.168.50.42 console
__FIXED__
{FIRST} 192.168.50.41
__NAMES__
{FIRST} Demo
__FEATURES__
FULLCONENAT
__END__
"""


class OfflineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.private = Path(temp.name)
        mock = patch.object(build, 'local', self.private)
        mock.start()
        self.addCleanup(mock.stop)
        self.rows = inventory.convert(SAMPLE)[2]
        self.save()

    def save(self):
        (self.private / 'inventory.json').write_text(
            json.dumps({'rows': self.rows}), encoding='utf8')

    def test_inventory_merges_by_ip_and_mac(self):
        self.assertEqual(len(self.rows), 2)
        self.assertEqual(self.rows[0][2], 'Demo')
        for kind in ['ARP', '固定', '租约', 'REACHABLE']:
            self.assertIn(kind, self.rows[0][3])

    def test_reject_incomplete_or_wrong_device(self):
        for text in (SAMPLE.replace('__END__', ''), SAMPLE.replace('TX-AX6000', 'Other')):
            with self.assertRaises(ValueError):
                inventory.convert(text)

    def test_generate_selected_only_and_back_up_previous(self):
        with contextlib.redirect_stdout(io.StringIO()):
            build.make(['41'])
            old = (self.private / 'policy.sh').read_text('ascii')
            self.assertIn(FIRST, old)
            self.assertNotIn(SECOND, old)
            self.assertNotIn('@DEVICES@', old)
            build.make(['192.168.50.42'])
            self.assertEqual((self.private / 'policy.previous').read_text('ascii'), old)
            self.assertIn(SECOND, (self.private / 'policy.sh').read_text('ascii'))

    def test_reject_invalid_duplicate_or_missing_selection(self):
        for args in ([], ['1'], ['255'], ['43'], ['41','41'], ['192.0.2.41']):
            with self.assertRaises(ValueError):
                build.make(args)
        self.assertFalse((self.private / 'policy.sh').exists())

    def test_reject_ambiguous_ip_and_untrusted_mac(self):
        self.rows.append([self.rows[0][0], SECOND])
        self.save()
        with self.assertRaises(ValueError):
            build.make(['41'])
        self.rows[1][1] = 'invalid'
        self.save()
        with self.assertRaises(ValueError):
            build.make(['42'])

    def test_private_bundle_file_list(self):
        base = self.private / 'example'
        local = base / 'local'
        local.mkdir(parents=True)
        files = {'FullCone.bat','Refresh.bat','local/known_hosts',
                 'local/ssh_config','local/policy.sh','使用说明.md'}
        for f in files:
            src = build.root / f
            (base / f).write_bytes(b'fixture' if f.startswith('local/') else src.read_bytes())
        (local / 'ssh_config').write_text('Host 192.168.50.1\n    User demo\n', encoding='ascii')
        (local / 'inventory.json').write_text('private')
        with patch.object(build, 'root', base), patch.object(build, 'local', local):
            with contextlib.redirect_stdout(io.StringIO()):
                build.bundle()
            with zipfile.ZipFile(local / 'FullCone-Windows.zip') as archive:
                self.assertEqual(set(archive.namelist()), {'FullCone/'+f for f in files})
            (local / 'ssh_config').write_text('Invalid configuration')
            with self.assertRaises(ValueError):
                build.bundle()


if __name__ == '__main__':
    unittest.main()
