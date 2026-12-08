import re
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[1] / 'app' / 'templates'


class LibraryTemplateEscapingTests(unittest.TestCase):
    """Library metadata (TitleDB, game-file NACP names, file names) is untrusted."""

    def test_library_list_view_escapes_title_fields(self):
        source = (TEMPLATES / 'index.html').read_text(encoding='utf-8')
        start = source.index('const title = getLibraryDisplayTitle(game);\n            const subtitle')
        block = source[start:start + 2500]
        for name in ('title', 'subtitle', 'versionText', 'game.app_type'):
            with self.subTest(field=name):
                raw = re.search(r'>\$\{' + re.escape(name) + r'\}<', block)
                self.assertIsNone(raw, f'{name} is interpolated into HTML without escapeHtml')
        self.assertIn('${escapeHtml(title)}</div>', block)
        self.assertIn('${escapeHtml(subtitle)}</div>', block)


class EscapeHelperTests(unittest.TestCase):
    """Escape helpers are used inside HTML attributes, so they must escape quotes."""

    def test_template_escape_helpers_escape_quotes(self):
        pattern = re.compile(r'function _?escapeHtml\([^)]*\)\s*\{(.*?)\n\s*\}', re.S)
        found = 0
        for template in sorted(TEMPLATES.glob('*.html')):
            for body in pattern.findall(template.read_text(encoding='utf-8')):
                found += 1
                with self.subTest(template=template.name):
                    self.assertNotIn('innerHTML', body, 'textContent/innerHTML escaping leaves quotes unescaped')
                    self.assertIn('&quot;', body)
                    self.assertIn('&#39;', body)
        self.assertGreaterEqual(found, 5)


if __name__ == '__main__':
    unittest.main()
