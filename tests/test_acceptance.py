from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"checks"))
import acceptance as audit


class Trust(unittest.TestCase):
    def setUp(self):
        path = "/nix/store/" + "a"*32 + "-nixos-system-test-26.11"
        self.old = {host: dict(trust="a"*64, drv=path+".drv", path=path) for host in audit.EXPECTED}

    def test_missing_host_or_changed_authority(self):
        self.assertEqual(len(audit.compare(self.old, self.old)), 6)
        bad = self.old.copy()
        del bad["laptop"]
        self.assertRaises(ValueError, audit.compare, self.old, bad)
        bad["laptop"] = dict(self.old["laptop"], trust="b"*64)
        self.assertRaises(ValueError, audit.compare, self.old, bad)

    def test_unexplained_output(self):
        new = self.old.copy()
        path = self.old["desktop"]["path"] + "2"
        new["desktop"] = dict(new["desktop"], path=path, drv=path+".drv")
        self.assertRaises(ValueError, audit.compare, self.old, new)
        new = self.old.copy()
        new["oracle-vps"] = dict(new["oracle-vps"], path=path)
        self.assertRaises(ValueError, audit.compare, self.old, new)
