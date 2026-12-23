import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools' / 'antislop.py'
CONFIG = ROOT / 'tools' / 'antislop.json'
FIXTURES = Path(__file__).parent / 'fixtures'
SPEC = importlib.util.spec_from_file_location('antislop', SCRIPT)
antislop = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(antislop)


class AntislopTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(CONFIG.read_text())
        self.config['exclude'] = []

    def check(self, name):
        return antislop.scan(FIXTURES / name, self.config)

    def cli(self, *arguments):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, arguments)],
                              capture_output=True, text=True)

    def test_one_positive_fixture_per_rule(self):
        rules = {rule['id'] for rule in self.config['rules']}
        rules.update(rule['id'] for rule in self.config['structural_rules'])
        fixtures = {path.stem for path in FIXTURES.iterdir() if not path.stem.startswith('clean-')}
        self.assertEqual(fixtures, rules)
        for path in sorted(FIXTURES.iterdir()):
            if path.stem in rules:
                with self.subTest(rule=path.stem):
                    findings = self.check(path.name)
                    self.assertIn(path.stem, [item['rule'] for item in findings])
                    self.assertTrue(all(item['line'] >= 1 for item in findings))

    def test_clean_fixtures(self):
        for path in sorted(FIXTURES.glob('clean-*')):
            with self.subTest(fixture=path.name):
                self.assertEqual(self.check(path.name), [])

    def test_exit_codes_and_json(self):
        warning = self.cli(FIXTURES / 'comment-step.sh', '--json')
        self.assertEqual(warning.returncode, 0)
        self.assertEqual(json.loads(warning.stdout)[0]['severity'], 'warning')
        strict = self.cli(FIXTURES / 'comment-step.sh', '--strict')
        self.assertEqual(strict.returncode, 1)
        error = self.cli(FIXTURES / 'stub-body.py', '--json')
        self.assertEqual(error.returncode, 1)
        clean = self.cli(FIXTURES / 'clean-abstract.py', '--strict', '--json')
        self.assertEqual((clean.returncode, json.loads(clean.stdout)), (0, []))

    def test_secret_diagnostics_never_include_value(self):
        path = FIXTURES / 'hardcoded-secret.yml'
        value = path.read_text().split('"')[1]
        for options in ([], ['--json']):
            result = self.cli(path, *options)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(value, result.stdout + result.stderr)
            self.assertIn('credential-literal', result.stdout)
        finding = self.check(path.name)[0]
        self.assertEqual(set(finding), {'file', 'line', 'rule', 'severity', 'message', 'kind'})

    def test_config_exclusion_and_severity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'generated').mkdir()
            (root / 'generated' / 'stub.py').write_bytes((FIXTURES / 'stub-body.py').read_bytes())
            config = json.loads(CONFIG.read_text())
            self.assertEqual(antislop.scan(root, config), [])
            config['exclude'] = []
            self.assertEqual(len(antislop.scan(root, config)), 1)
            for rule in config['structural_rules']:
                rule['severity'] = 'warning'
            target = root / 'config.json'
            target.write_text(json.dumps(config))
            self.assertEqual(self.cli(root, '--config', target).returncode, 0)

    def test_line_numbers_and_inline_ignore(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'renew.sh'
            path.write_text('\n\n# Step 2: Reload\nnginx -s reload\n')
            self.assertEqual(antislop.scan(path, self.config)[0]['line'], 3)
            path.write_text('nginx -t || true # antislop: ignore — best-effort probe.\n')
            self.assertEqual(antislop.scan(path, self.config), [])

    def test_invalid_inputs_do_not_report_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'broken.py'
            path.write_text('def broken(:\n')
            result = self.cli(path, '--json')
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertEqual(self.cli(path.parent / 'missing').returncode, 2)

    def test_language_variants(self):
        cases = [
            ('commented-code', 'css', '/* color: red; */'),
            ('commented-code', 'yml', '# image: nginx:alpine\n'),
            ('commented-code', 'conf', '# listen 80;\n'),
            ('generic-error', 'conf', 'return 500 "error";\n'),
            ('comment-obvious', 'sh', '# Renew certificates\ncertbot renew\n'),
            ('empty-handler', 'js', 'try { renew(); } catch (e) {}'),
            ('empty-handler', 'sh', 'nginx -t || {}'),
            ('silent-fallback', 'js', 'try { renew(); } catch (e) { return null; }'),
            ('silent-fallback', 'py', 'def renew():\n    try:\n        run()\n    except OSError:\n        return None\n'),
            ('silent-fallback', 'sh', 'renew() { nginx -t || return 0; }'),
            ('stub-body', 'sh', 'renew() { :; }'),
            ('stub-body', 'sh', 'renew() { return; }'),
            ('stub-body', 'py', 'def renew():\n    raise NotImplementedError()\n'),
            ('stub-body', 'py', 'def renew():\n    ...\n'),
            ('dead-code', 'sh', 'if false; then\n    nginx -t\nfi\n'),
            ('dead-code', 'js', 'if (false) { renew(); }'),
            ('dead-code', 'js', 'function port() {\nreturn 80;\nreturn 443;\n}'),
            ('dead-code', 'py', 'if False:\n    renew()\n'),
            ('comment-divider', 'sh', '# CERTIFICATE RENEWAL\n'),
            ('comment-end', 'js', '} // end if\n'),
            ('comment-signature', 'js', '/**\n * @returns The result.\n */'),
        ]
        with tempfile.TemporaryDirectory() as directory:
            for rule, suffix, content in cases:
                with self.subTest(rule=rule, suffix=suffix, content=content):
                    path = Path(directory) / ('sample.' + suffix)
                    path.write_text(content)
                    self.assertIn(rule, [item['rule'] for item in antislop.scan(path, self.config)])

    def test_all_secret_kinds_are_redacted(self):
        samples = [
            ('private-key', '-----BEGIN ' + 'PRIVATE KEY-----'),
            ('cloud-access-key', 'AKIA' + 'A' * 16),
            ('service-token', 'ghp_' + 'a' * 30),
            ('credential-literal', 'password=' + 'unit-test-only-12345'),
            ('url-credential', 'postgres://test-user:unit-test-only@localhost/db'),  # antislop: ignore — fake URL credential tests redaction.
        ]
        with tempfile.TemporaryDirectory() as directory:
            for kind, content in samples:
                with self.subTest(kind=kind):
                    path = Path(directory) / 'sample.yml'
                    path.write_text(content + '\n')
                    result = self.cli(path, '--json')
                    self.assertEqual(result.returncode, 1)
                    findings = json.loads(result.stdout)
                    self.assertIn(kind, [item['kind'] for item in findings])
                    self.assertNotIn(content, result.stdout + result.stderr)

    def test_ignore_marker_in_string_does_not_suppress(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'renew.sh'
            path.write_text('nginx -t || true; echo "antislop: ignore"\n')
            self.assertEqual(antislop.scan(path, self.config)[0]['rule'], 'silent-fallback')

    def test_fixture_directory_is_excluded_in_project_scan(self):
        config = json.loads(CONFIG.read_text())
        findings = antislop.scan(ROOT, config)
        self.assertEqual([item for item in findings if item['file'].startswith('tests/fixtures/')], [])

    def test_checker_checks_itself(self):
        self.assertEqual(antislop.scan(SCRIPT, self.config), [])


if __name__ == '__main__':
    unittest.main()
