import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / '.github' / 'workflows'


def read_workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(encoding='utf-8'), Loader=yaml.BaseLoader)


def run_script(script, root, env):
    bash = shutil.which('bash')
    if os.name == 'nt':
        candidate = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/bin/bash.exe'
        bash = str(candidate) if candidate.is_file() else bash
    if not bash:
        raise unittest.SkipTest('Bash is required for workflow shell checks')
    # Stub external commands; execute the actual workflow shell script.
    preamble = '''
git() { printf 'v1.2.3-4-gabcdef0\\n'; }
docker() {
  printf '%s\\n' "$*" >> "$TEST_DOCKER_LOG"
  if [[ "$*" == *--format* ]]; then printf 'sha256:%s\\n' "$(printf 'c%.0s' {1..64})"
  elif [[ "$3" == inspect ]]; then printf '%s\\n' "$TEST_MANIFEST"; fi
}
'''
    path = root / 'script.sh'
    path.write_text(preamble + script, encoding='utf-8')
    return subprocess.run([bash, '-e', '-o', 'pipefail', path.as_posix()], cwd=root,
                          env=dict(os.environ, **env), capture_output=True, text=True)


class DockerWorkflowTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.tmp').mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=ROOT / '.tmp', prefix='workflow-tests-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.shared = read_workflow('docker-native-build.yml')
        self.env = {
            'RUNNER_TEMP': self.root.as_posix(), 'GITHUB_OUTPUT': (self.root / 'output').as_posix(),
            'GITHUB_STEP_SUMMARY': (self.root / 'summary').as_posix(),
            'GITHUB_REF': 'refs/tags/v1.2.3', 'GITHUB_REF_NAME': 'dev',
            'GITHUB_SHA': 'abcdef0123456789', 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
            'VALIDATION_ONLY': 'false', 'IMAGE': 'ghcr.io/example-owner/aerofoil',
            'GITHUB_REPOSITORY_OWNER': 'Example-Owner',
            'SOURCE_URL': 'https://github.com/Example-Owner/AeroFoil',
            'IMAGE_TAGS': 'ghcr.io/example-owner/aerofoil:dev\nghcr.io/example-owner/aerofoil:sha-abcdef0',
            'TEST_DOCKER_LOG': (self.root / 'docker-log').as_posix(),
            'TEST_MANIFEST': json.dumps({'manifests': [
                {'platform': {'os': 'linux', 'architecture': arch}} for arch in ('amd64', 'arm64')
            ]}),
        }

    def metadata(self, name):
        workflow = read_workflow(name)
        script = workflow['jobs']['metadata']['steps'][-1]['run']
        result = run_script(script, self.root, self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return (self.root / 'output').read_text()

    def test_builds_log_in_to_ghcr_with_the_workflow_token(self):
        for job in ('build', 'publish'):
            login = next(s for s in self.shared['jobs'][job]['steps'] if 'login-action' in s.get('uses', ''))
            self.assertEqual(login['with']['registry'], 'ghcr.io')
            self.assertEqual(login['with']['password'], '${{ secrets.GITHUB_TOKEN }}')
        self.assertEqual(self.shared['permissions']['packages'], 'write')
        self.assertNotIn('secrets', self.shared['on']['workflow_call'])
        for caller in ('docker-image.yml', 'docker-image-dev.yml'):
            self.assertEqual(read_workflow(caller)['permissions']['packages'], 'write')

    def test_published_digest_is_signed_keylessly(self):
        # Callers must grant id-token, or the reusable workflow cannot sign.
        self.assertEqual(self.shared['permissions']['id-token'], 'write')
        for caller in ('docker-image.yml', 'docker-image-dev.yml'):
            self.assertEqual(read_workflow(caller)['permissions']['id-token'], 'write')
        steps = self.shared['jobs']['publish']['steps']
        names = [s['name'] for s in steps]
        self.assertLess(names.index('Publish and verify multi-platform image'), names.index('Sign image'))
        sign = steps[names.index('Sign image')]
        self.assertEqual(sign['env']['DIGEST'], '${{ steps.publish.outputs.digest }}')
        self.assertIn('cosign sign --yes --new-bundle-format=false', sign['run'])
        self.assertIn('"$IMAGE@$DIGEST"', sign['run'])
        self.assertEqual(self.shared['on']['workflow_call']['outputs']['digest']['value'],
                         '${{ jobs.publish.outputs.digest }}')

    def test_native_runner_matrix_and_publish_gate(self):
        matrix = self.shared['jobs']['build']['strategy']['matrix']['include']
        self.assertEqual({m['arch']: m['runner'] for m in matrix},
                         {'amd64': 'ubuntu-24.04', 'arm64': 'ubuntu-24.04-arm'})
        self.assertEqual(self.shared['jobs']['publish']['needs'], 'build')
        self.assertNotIn('if', self.shared['jobs']['publish'])
        build_steps = self.shared['jobs']['build']['steps']
        self.assertLess(next(i for i, s in enumerate(build_steps) if 'runtime' in s['name']),
                        next(i for i, s in enumerate(build_steps) if s['name'] == 'Upload verified digest'))

    def test_branch_tags_are_preserved(self):
        output = self.metadata('docker-image-dev.yml')
        self.assertIn('version=v1.2.3-4-gabcdef0-dev', output)
        self.assertIn('image=ghcr.io/example-owner/aerofoil\n', output)
        self.assertIn('ghcr.io/example-owner/aerofoil:dev\nghcr.io/example-owner/aerofoil:sha-abcdef0', output)

    def test_default_branch_publishes_latest(self):
        self.env['GITHUB_REF_NAME'] = 'master'
        output = self.metadata('docker-image-dev.yml')
        self.assertIn('version=v1.2.3-4-gabcdef0\n', output)
        self.assertIn('ghcr.io/example-owner/aerofoil:latest\nghcr.io/example-owner/aerofoil:sha-abcdef0', output)
        self.assertNotIn(':dev', output)

    def test_image_name_is_lowercase_ghcr(self):
        output = self.metadata('docker-image.yml')
        self.assertIn('image=ghcr.io/example-owner/aerofoil\n', output)
        self.assertNotIn('Example-Owner', output)

    def test_validation_only_uses_unique_tag(self):
        self.env.update(VALIDATION_ONLY='true', GITHUB_REF_NAME='fixture-branch')
        output = self.metadata('docker-image-dev.yml')
        self.assertIn('ghcr.io/example-owner/aerofoil:validation-123-2', output)
        self.assertNotIn('ghcr.io/example-owner/aerofoil:dev', output)
        self.assertIn('validation', read_workflow('docker-image-dev.yml')['concurrency']['group'])

    def test_other_branches_cannot_publish_dev(self):
        self.env['GITHUB_REF_NAME'] = 'fixture-branch'
        script = read_workflow('docker-image-dev.yml')['jobs']['metadata']['steps'][-1]['run']
        self.assertNotEqual(run_script(script, self.root, self.env).returncode, 0)

    def test_release_tags_are_preserved(self):
        output = self.metadata('docker-image.yml')
        for tag in ('1.2.3', '1', '1.2', 'sha-abcdef0'):
            self.assertIn('ghcr.io/example-owner/aerofoil:' + tag + '\n', output)
        # "latest" follows the default branch, so releases do not move it.
        self.assertNotIn(':latest', output)

    def test_prerelease_keeps_major_and_minor_tags(self):
        self.env['GITHUB_REF'] = 'refs/tags/v1.2.3-beta.1'
        output = self.metadata('docker-image.yml')
        self.assertIn('ghcr.io/example-owner/aerofoil:1.2\n', output)
        self.assertIn('ghcr.io/example-owner/aerofoil:1.2.3-beta.1\n', output)

    def publish(self):
        steps = self.shared['jobs']['publish']['steps']
        script = next(s for s in steps if s['name'] == 'Publish and verify multi-platform image')['run']
        return run_script(script, self.root, self.env)

    def digests(self):
        directory = self.root / 'digests'
        directory.mkdir()
        for arch, digit in [('amd64', 'a'), ('arm64', 'b')]:
            (directory / arch).write_text('sha256:' + digit * 64)

    def assert_no_publication(self):
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'docker-log').exists())

    def test_publish_uses_both_digests_and_all_tags(self):
        self.digests()
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        log = (self.root / 'docker-log').read_text()
        self.assertIn('--tag ghcr.io/example-owner/aerofoil:dev --tag ghcr.io/example-owner/aerofoil:sha-abcdef0', log)
        self.assertIn('--annotation index:org.opencontainers.image.source=https://github.com/Example-Owner/AeroFoil', log)
        for digit in ('a', 'b'):
            self.assertIn('ghcr.io/example-owner/aerofoil@sha256:' + digit * 64, log)
        self.assertIn('digest=sha256:' + 'c' * 64 + '\n', (self.root / 'output').read_text())

    def release(self, existing=False):
        job = read_workflow('docker-image.yml')['jobs']['release']
        self.assertEqual(job['permissions'], {'contents': 'write'})
        self.assertEqual(job['needs'], ['metadata', 'build'])
        stub = '''
gh() {
  printf '%s\\n' "$*" >> "$TEST_GH_LOG"
  if [[ "$1 $2" == "release view" ]]; then return ''' + ('0' if existing else '1') + '''; fi
}
'''
        self.env.update(TEST_GH_LOG=(self.root / 'gh-log').as_posix(), TAG='v1.2.3',
                        DIGEST='sha256:' + 'c' * 64,
                        IMAGE='ghcr.io/example-owner/aerofoil',
                        IMAGE_TAGS='ghcr.io/example-owner/aerofoil:1.2.3\nghcr.io/example-owner/aerofoil:1.2\n',
                        SIGNER='https://github.com/Example-Owner/AeroFoil/.github/workflows/'
                               'docker-native-build.yml@refs/tags/v1.2.3')
        result = run_script(stub + job['steps'][-1]['run'], self.root, self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return (self.root / 'gh-log').read_text(), (self.root / 'release-notes.md').read_text()

    def test_release_notes_pin_the_signed_digest(self):
        log, notes = self.release()
        self.assertIn('release create v1.2.3 --verify-tag --title v1.2.3', log)
        self.assertNotIn('--prerelease', log)
        self.assertIn('ghcr.io/example-owner/aerofoil:1.2.3@sha256:' + 'c' * 64, notes)
        self.assertIn('- `ghcr.io/example-owner/aerofoil:1.2`', notes)
        self.assertIn('cosign verify ghcr.io/example-owner/aerofoil@sha256:' + 'c' * 64 + ' \\\n'
                      '  --certificate-oidc-issuer https://token.actions.githubusercontent.com \\\n', notes)
        self.assertIn('--certificate-identity https://github.com/Example-Owner/AeroFoil/.github/workflows/'
                      'docker-native-build.yml@refs/tags/v1.2.3', notes)

    def test_rerun_updates_existing_release(self):
        log, _ = self.release(existing=True)
        self.assertIn('release edit v1.2.3 --notes-file', log)
        self.assertNotIn('release create', log)

    def test_release_rejects_missing_digest(self):
        self.env['DIGEST'] = ''
        job = read_workflow('docker-image.yml')['jobs']['release']
        self.assertNotEqual(run_script(job['steps'][-1]['run'], self.root, self.env).returncode, 0)

    def test_missing_architecture_blocks_publication(self):
        self.digests()
        (self.root / 'digests/arm64').unlink()
        self.assert_no_publication()

    def test_invalid_digest_blocks_publication(self):
        self.digests()
        (self.root / 'digests/arm64').write_text('invalid digest')
        self.assert_no_publication()

    def test_foreign_image_tag_blocks_publication(self):
        self.digests()
        self.env['IMAGE_TAGS'] += '\nexample/other:latest'
        self.assert_no_publication()

    def test_incomplete_manifest_fails_verification(self):
        self.digests()
        self.env['TEST_MANIFEST'] = json.dumps({'manifests': [
            {'platform': {'os': 'linux', 'architecture': 'amd64'}}
        ]})
        self.assertNotEqual(self.publish().returncode, 0)