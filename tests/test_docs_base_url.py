import unittest

from app.constants import DEFAULT_DOCS_BASE_URL, resolve_docs_base_url


class DocsBaseUrlTests(unittest.TestCase):
    def test_build_provided_url_is_used(self):
        url = 'https://github.com/example-owner/AeroFoil/blob/master/docs'
        self.assertEqual(resolve_docs_base_url(url), url)
        self.assertEqual(resolve_docs_base_url(url + '/'), url)

    def test_empty_or_invalid_values_fall_back_to_upstream(self):
        for value in ('', '   ', 'javascript:alert(1)', 'not a url', 'ftp://example.test/docs'):
            with self.subTest(value=value):
                self.assertEqual(resolve_docs_base_url(value), DEFAULT_DOCS_BASE_URL)


if __name__ == '__main__':
    unittest.main()
