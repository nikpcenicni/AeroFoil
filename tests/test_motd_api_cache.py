import unittest
from unittest.mock import MagicMock, patch

_IMPORT_ERROR = None
try:
    from app import app as app_module
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc


class MotdApiCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f'Missing dependency for MOTD tests: {_IMPORT_ERROR}')

    def setUp(self):
        app_module._motd_api_cache.update({'url': None, 'at': 0.0, 'values': None})

    def response(self, text):
        resp = MagicMock(status_code=200, text=text, headers={'Content-Type': 'text/plain'})
        return resp

    def test_motd_api_is_cached_per_url(self):
        settings = {'shop': {'motd_api_url': 'https://motd.example.test/a'}}
        with patch('app.app.app_settings', settings), \
                patch('app.app.requests.get', return_value=self.response('hello')) as get:
            self.assertEqual(app_module._resolve_motd_api_variables()['api_text'], 'hello')
            self.assertEqual(app_module._resolve_motd_api_variables()['api_text'], 'hello')
            self.assertEqual(get.call_count, 1)
            settings['shop']['motd_api_url'] = 'https://motd.example.test/b'
            app_module._resolve_motd_api_variables()
            self.assertEqual(get.call_count, 2)

    def test_cache_expires(self):
        settings = {'shop': {'motd_api_url': 'https://motd.example.test/a'}}
        with patch('app.app.app_settings', settings), \
                patch('app.app.requests.get', return_value=self.response('hello')) as get, \
                patch('app.app.time.time', side_effect=[1000.0, 1100.0]):
            app_module._resolve_motd_api_variables()
            app_module._resolve_motd_api_variables()
        self.assertEqual(get.call_count, 2)


if __name__ == '__main__':
    unittest.main()
