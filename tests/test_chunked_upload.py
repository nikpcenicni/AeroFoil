import io
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

_IMPORT_ERROR = None
try:
    from app import app as app_module
    from app.app import app as flask_app
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc

TMP_ROOT = Path(__file__).resolve().parents[1] / '.tmp' / 'chunked-upload-tests'


class ChunkedUploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for chunked upload tests: {_IMPORT_ERROR}')

    def setUp(self):
        shutil.rmtree(TMP_ROOT, ignore_errors=True)
        self.data_dir = TMP_ROOT / 'data'
        self.library = TMP_ROOT / 'library'
        self.library.mkdir(parents=True)
        app_module._chunk_uploads.clear()
        self.scan = patch('app.app.scan_library_path')
        self.enqueue = patch('app.app.enqueue_organize_paths')
        self.patches = [
            patch('app.app.DATA_DIR', str(self.data_dir)),
            patch('app.app.get_library_path', return_value=str(self.library)),
            patch('app.app.get_libraries_path', return_value=[str(self.library)]),
            patch('app.app.post_library_change'),
            patch('app.app._set_upload_job_stage'),
        ]
        for p in self.patches:
            p.start()
        self.scan_mock = self.scan.start()
        self.enqueue_mock = self.enqueue.start()

    def tearDown(self):
        self.enqueue.stop()
        self.scan.stop()
        for p in reversed(self.patches):
            p.stop()
        app_module._chunk_uploads.clear()
        shutil.rmtree(TMP_ROOT, ignore_errors=True)

    def send(self, upload_id='upload-12345', offset=0, data=b'', total=9, filename='Example Title.nsp', index=0):
        form = {
            'upload_id': upload_id,
            'library_id': '1',
            'file_index': str(index),
            'filename': filename,
            'total_size': str(total),
            'offset': str(offset),
            'chunk': (io.BytesIO(data), filename),
        }
        with flask_app.test_request_context('/api/upload/library/chunk', method='POST', data=form,
                                            content_type='multipart/form-data'):
            result = app_module.upload_library_chunk.__wrapped__()
        response, status = result if isinstance(result, tuple) else (result, 200)
        return status, response.get_json()

    def finish(self, upload_id='upload-12345'):
        with flask_app.test_request_context('/api/upload/library/finish', method='POST', json={'upload_id': upload_id}):
            result = app_module.upload_library_finish.__wrapped__()
        response, status = result if isinstance(result, tuple) else (result, 200)
        return status, response.get_json()

    def test_chunks_are_assembled_into_the_library(self):
        self.assertEqual(self.send(offset=0, data=b'abc')[1], {'success': True, 'received': 3, 'complete': False})
        self.assertEqual(self.send(offset=3, data=b'def')[1]['received'], 6)
        status, payload = self.send(offset=6, data=b'ghi')
        self.assertEqual((status, payload['complete']), (200, True))
        stored = self.library / 'Example_Title.nsp'
        self.assertEqual(stored.read_bytes(), b'abcdefghi')

        status, payload = self.finish()
        self.assertEqual((status, payload['uploaded']), (200, 1))
        self.scan_mock.assert_called_once_with(str(self.library))
        self.enqueue_mock.assert_called_once_with([str(stored)])
        self.assertFalse((self.data_dir / 'tmp' / 'library-chunks' / 'upload-12345').exists())

    def test_wrong_offset_reports_expected_offset(self):
        self.send(offset=0, data=b'abc')
        status, payload = self.send(offset=0, data=b'abc')
        self.assertEqual(status, 409)
        self.assertEqual(payload['expected_offset'], 3)

    def test_rejects_bad_extension_and_upload_id(self):
        self.assertEqual(self.send(filename='notes.txt', data=b'abc')[0], 400)
        self.assertEqual(self.send(upload_id='../../etc', data=b'abc')[0], 400)

    def test_rejects_more_data_than_declared(self):
        status, _ = self.send(offset=0, data=b'0123456789ab', total=9)
        self.assertEqual(status, 413)
        part = self.data_dir / 'tmp' / 'library-chunks' / 'upload-12345' / '0.part'
        self.assertEqual(part.stat().st_size, 0)

    def test_finish_without_files_fails(self):
        self.assertEqual(self.finish()[0], 400)
        self.scan_mock.assert_not_called()


if __name__ == '__main__':
    unittest.main()
