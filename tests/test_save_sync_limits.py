import io
import os
import shutil
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

_IMPORT_ERROR = None
try:
    from flask import g
    from app import app as app_module
    from app.app import app as flask_app
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc

TMP_ROOT = Path(__file__).resolve().parents[1] / '.tmp' / 'save-sync-limit-tests'


def _zip_bytes(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class SaveSyncLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for save sync limit tests: {_IMPORT_ERROR}')

    def setUp(self):
        shutil.rmtree(TMP_ROOT, ignore_errors=True)
        TMP_ROOT.mkdir(parents=True)
        self.dir_patch = patch('app.app.SAVE_SYNC_DIR', str(TMP_ROOT / 'saves'))
        self.dir_patch.start()
        self.user = SimpleNamespace(id=7, user='example-user')

    def tearDown(self):
        self.dir_patch.stop()
        shutil.rmtree(TMP_ROOT, ignore_errors=True)

    def write_zip(self, files):
        path = TMP_ROOT / 'archive.zip'
        path.write_bytes(_zip_bytes(files))
        return str(path)

    def test_extraction_rejects_oversized_archives(self):
        archive = self.write_zip({'save.bin': b'x' * 2048})
        with patch('app.app.MAX_SAVE_EXTRACT_BYTES', 1024):
            with self.assertRaises(ValueError):
                app_module._save_sync_safe_extract_zip(archive, str(TMP_ROOT / 'out'))

    def test_extraction_rejects_too_many_entries(self):
        archive = self.write_zip({f'file{i}.bin': b'x' for i in range(5)})
        with patch('app.app.MAX_SAVE_ARCHIVE_ENTRIES', 3):
            with self.assertRaises(ValueError):
                app_module._save_sync_safe_extract_zip(archive, str(TMP_ROOT / 'out'))

    def test_normal_archive_extracts(self):
        archive = self.write_zip({'data/save.bin': b'example save'})
        app_module._save_sync_safe_extract_zip(archive, str(TMP_ROOT / 'out'))
        self.assertEqual((TMP_ROOT / 'out' / 'data' / 'save.bin').read_bytes(), b'example save')

    def test_usage_counts_all_files_for_the_user(self):
        user_dir = Path(app_module._save_sync_user_dir(self.user))
        (user_dir / 'title').mkdir(parents=True)
        (user_dir / 'title' / 'a.zip').write_bytes(b'x' * 100)
        (user_dir / 'title' / 'latest.bin').write_bytes(b'x' * 50)
        self.assertEqual(app_module._save_sync_usage_bytes(self.user), 150)

    def test_upload_is_refused_over_quota(self):
        user_dir = Path(app_module._save_sync_user_dir(self.user))
        user_dir.mkdir(parents=True)
        (user_dir / 'existing.zip').write_bytes(b'x' * (1024 * 1024))
        data = _zip_bytes({'save.bin': b'example save'})
        with patch.dict(os.environ, {'AEROFOIL_SAVE_SYNC_QUOTA_MB': '1'}):
            with flask_app.test_request_context(
                '/api/saves/upload/0100000000010000', method='POST',
                data={'file': (io.BytesIO(data), 'save.zip'), 'save_type': 'account'},
                content_type='multipart/form-data',
            ):
                g.save_sync_user = self.user
                response, status = app_module.upload_save_api.__wrapped__('0100000000010000')
        self.assertEqual(status, 413)
        self.assertIn('limit', response.get_json()['message'])


if __name__ == '__main__':
    unittest.main()
