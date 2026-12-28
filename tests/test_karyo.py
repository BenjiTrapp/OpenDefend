"""Exercise the optional exporter without installing the native Karyo stack."""
from hashlib import sha256
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock


exporter = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'bin/opendefend-karyo.py'))


class KaryoExporterTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.source = Path(folder.name) / 'fixture'
        self.source.write_bytes(b'MZ fixture')
        self.digest = sha256(self.source.read_bytes()).hexdigest()
        self.engine = MagicMock()
        self.project = self.engine.create.return_value
        self.project.sha256 = self.digest
        self.project.arch = 'x86_64'
        self.project.image_base = 0x140000000
        self.ir = self.project.func.return_value.lift.return_value
        self.ir.metrics = SimpleNamespace(**dict.fromkeys(exporter['FIELDS'], 1))
        self.ir.text = 'a' * 25000
        self.ir.verify.return_value = (True, '')

    def analyze(self):
        return exporter['analyze'](self.engine, self.source, self.digest, 0x140001000, 'test')

    def test_isolated_static_passes_and_rollback(self):
        result = self.analyze()
        self.assertEqual(result['schema'], 'opendefend.karyo.v1')
        self.assertTrue(result['before']['partial'])
        self.assertEqual(len(result['after']['text']), 24000)
        self.assertEqual(result['after']['ir_sha256'], sha256(self.ir.text.encode()).hexdigest())
        self.ir.run_passes.assert_called_once_with(self.engine.passes.DEOBF_STANDARD_PIPELINE)
        self.assertEqual(self.ir.verify.call_count, 2)
        experiment = self.project.experiment.return_value
        experiment.__exit__.assert_called_once()
        experiment.__enter__.return_value.commit.assert_not_called()
        copy, workspace = self.engine.create.call_args.args
        self.assertFalse(copy.exists() or workspace.exists())
        self.assertEqual(self.source.read_bytes(), b'MZ fixture')

    def test_mismatch_and_invalid_ir_are_rejected(self):
        self.source.write_bytes(b'MZ changed')
        with self.assertRaises(ValueError):
            self.analyze()
        self.engine.create.assert_not_called()
        self.source.write_bytes(b'MZ fixture')
        self.ir.verify.return_value = (False, 'invalid')
        with self.assertRaisesRegex(ValueError, 'invalid LLVM'):
            self.analyze()
        self.ir.run_passes.assert_not_called()
        self.project.experiment.return_value.__exit__.assert_called_once()
