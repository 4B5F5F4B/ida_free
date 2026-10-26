import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from ghidra import sources
from ida_free_installer import cli, core, downloads, ghidra, headless


class GhidraWorkflowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='ida workflow test ')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.artifact = self.root / 'artifact'
        self.artifact.mkdir()
        self.cache = self.root / 'cache'

    def test_missing_compiler_fails_before_source_download(self):
        with patch.object(ghidra, 'active', return_value=False), \
                patch.object(ghidra.shutil, 'which', return_value='git'), \
                patch.object(ghidra.native, 'compiler_environment', side_effect=ValueError('absent')), \
                patch.object(ghidra, 'download') as download:
            with self.assertRaisesRegex(ValueError, 'Ghidra compilation needs Visual Studio'):
                ghidra.prepare_install(self.root, self.cache)
            download.assert_not_called()

    def test_prebuilt_needs_neither_git_nor_compiler(self):
        with patch.object(ghidra.native, 'compiler_environment') as compiler, \
                patch.object(ghidra, 'download') as download, \
                patch.object(ghidra.plugin, 'preflight') as preflight:
            result = ghidra.prepare_install(self.root, self.cache, True, self.artifact)
            self.assertEqual(result, self.artifact)
            preflight.assert_called_once_with(self.root, self.artifact)
            compiler.assert_not_called()
            download.assert_not_called()

    def test_repeat_install_verifies_without_network_or_compiler(self):
        with patch.object(ghidra, 'active', return_value=True), \
                patch.object(ghidra, 'verify', return_value={'sources': sources.LOCK, 'adapter_sha256': sources.adapter_hashes()}) as verify, \
                patch.object(ghidra.native, 'compiler_environment') as compiler, \
                patch.object(ghidra, 'download') as download:
            self.assertIsNone(ghidra.prepare_install(self.root, self.cache, offline=True))
            verify.assert_called_once_with(self.root)
            compiler.assert_not_called()
            download.assert_not_called()

    def test_build_uses_target_machine_cache_and_propagates_offline(self):
        source, sdk = self.root / 'upstream', self.root / 'sdk/src'
        with patch.object(ghidra, 'active', return_value=False), \
                patch.object(ghidra.shutil, 'which', return_value='git'), \
                patch.object(ghidra.native, 'compiler_environment', return_value={'WindowsSdkDir': 'sdk'}), \
                patch.object(ghidra, 'download', return_value=(source, sdk)) as download, \
                patch.object(ghidra.build, 'build', return_value=self.artifact) as build, \
                patch.object(ghidra.plugin, 'preflight'):
            self.assertEqual(ghidra.prepare_install(self.root, self.cache, True, jobs=2), self.artifact)
            download.assert_called_once_with(self.cache, True, None, None)
            args, kwargs = build.call_args
            self.assertEqual(args[:2], (source, sdk))
            self.assertTrue(args[2].is_relative_to(self.cache))
            self.assertEqual(args[3], 2)
            self.assertEqual(kwargs, {'offline': True, 'package_cache': self.cache})

    def test_repeat_old_build_requires_update_instead_of_silently_skipping_adapter(self):
        with patch.object(ghidra, 'active', return_value=True), \
                patch.object(ghidra, 'verify', return_value={'sources': sources.LOCK}), \
                patch.object(ghidra, 'download') as download:
            with self.assertRaisesRegex(ValueError, 'GhidraUninstall'):
                ghidra.prepare_install(self.root, self.cache, offline=True)
            download.assert_not_called()

    def test_download_includes_domain_wheels_for_offline_build(self):
        source, sdk = self.root / 'source', self.root / 'sdk/src'
        with patch.object(ghidra.domain, 'download') as download, \
                patch.object(sources, 'verify'):
            self.assertEqual(ghidra.download(self.cache, True, source, sdk), (source, sdk))
            download.assert_called_once_with(self.cache, True)

    def test_headless_worker_blocks_deployment(self):
        with patch.object(ghidra.windows, 'require_closed'), \
                patch.object(ghidra.windows, 'running_target', return_value=[123]), \
                patch.object(ghidra.plugin, 'install') as install:
            with self.assertRaisesRegex(ValueError, '123'):
                ghidra.install_prepared(self.root, self.artifact)
            install.assert_not_called()

    def test_deployment_uses_existing_cli_lock(self):
        with patch.object(ghidra, 'require_closed'), patch.object(ghidra.plugin, 'install') as install:
            ghidra.install_prepared(self.root, self.artifact)
            install.assert_called_once_with(self.root, self.artifact, locked=True)


class GhidraSourceTests(unittest.TestCase):
    def test_offline_missing_sources_never_invokes_git_or_creates_checkout(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(sources, 'git') as git:
            with self.assertRaisesRegex(ValueError, 'Offline source cache missing'):
                sources.prepare(temp, 'ghidra', offline=True)
            git.assert_not_called()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_offline_git_disables_lazy_fetch_and_network_protocols(self):
        with patch.object(sources.shutil, 'which', return_value='git'), \
                patch.object(sources.subprocess, 'run', return_value=Mock(returncode=0, stdout='commit', stderr='')) as run:
            sources.git(Path('cache'), 'rev-parse', 'HEAD', offline=True)
            self.assertEqual(run.call_args.kwargs['env']['GIT_NO_LAZY_FETCH'], '1')
            command = run.call_args.args[0]
            self.assertIn('remote.origin.promisor=false', command)
            self.assertIn('protocol.https.allow=never', command)

    def test_failed_fetch_does_not_poison_cache_for_retry(self):
        def fail_fetch(folder, *args, **kwargs):
            if args[0] == 'fetch':
                raise ValueError('network unavailable')
            return ''
        with tempfile.TemporaryDirectory() as temp, patch.object(sources, 'git', side_effect=fail_fetch):
            with self.assertRaisesRegex(ValueError, 'network unavailable'):
                sources.prepare(temp, 'sdk')
            self.assertEqual(list(Path(temp).iterdir()), [])


@unittest.skipUnless(os.name == 'nt', 'Windows installer CLI')
class UnifiedCLITests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='ida cli test ')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.events = []
        def prepare_mcp(*args):
            self.events.append('prepare mcp')
            return contextlib.nullcontext('staged mcp')
        mocks = [
            patch.object(core, 'check_target', return_value={}),
            patch.object(core, 'installation_lock', lambda root: contextlib.nullcontext()),
            patch.object(cli.windows, 'require_closed'),
            patch.object(ghidra, 'require_closed'),
            patch.object(ghidra, 'check_removal'),
            patch.object(headless, 'prepare_install', side_effect=prepare_mcp),
            patch.object(headless, 'install_prepared', side_effect=lambda *a: self.events.append('mcp')),
            patch.object(headless, 'download'),
            patch.object(core, 'install', side_effect=lambda *a: self.events.append('python')),
            patch.object(ghidra, 'prepare_install', side_effect=lambda *a: self.events.append('build') or self.root),
            patch.object(ghidra, 'install_prepared', side_effect=lambda *a: self.events.append('plugin')),
        ]
        for item in mocks:
            item.start()
            self.addCleanup(item.stop)

    def invoke(self, action='install', *extra):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main([action, '--ida-dir', str(self.root), '--cache-dir', str(self.root / 'cache'), *extra])

    def test_default_install_preflights_and_installs_all_three(self):
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.events, ['prepare mcp', 'build', 'python', 'plugin', 'mcp'])

    def test_skip_ghidra_still_installs_mcp(self):
        self.assertEqual(self.invoke('install', '--skip-ghidra'), 0)
        self.assertEqual(self.events, ['prepare mcp', 'python', 'mcp'])

    def test_skip_mcp_still_installs_ghidra(self):
        self.assertEqual(self.invoke('install', '--skip-mcp'), 0)
        self.assertEqual(self.events, ['build', 'python', 'plugin'])

    def test_both_skips_install_only_python(self):
        self.assertEqual(self.invoke('install', '--skip-ghidra', '--skip-mcp'), 0)
        self.assertEqual(self.events, ['python'])

    def test_ghidra_only_does_not_install_python(self):
        self.assertEqual(self.invoke('ghidrainstall'), 0)
        self.assertEqual(self.events, ['build', 'plugin'])

    def test_build_failure_does_not_install_python(self):
        with patch.object(ghidra, 'prepare_install', side_effect=RuntimeError('compile failed')):
            self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.events, ['prepare mcp'])

    def test_deploy_failure_is_not_reported_as_success(self):
        with patch.object(ghidra, 'install_prepared', side_effect=OSError('disk full')):
            self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.events, ['prepare mcp', 'build', 'python'])

    def test_mcp_preflight_failure_prevents_all_installation(self):
        with patch.object(headless, 'prepare_install', side_effect=ValueError('Conflicting MCP file')):
            self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.events, [])

    def test_mcp_deploy_failure_returns_failure(self):
        with patch.object(headless, 'install_prepared', side_effect=OSError('disk full')):
            self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.events, ['prepare mcp', 'build', 'python', 'plugin'])

    def test_mcp_staging_is_released_when_python_install_fails(self):
        @contextlib.contextmanager
        def staged(*args):
            try:
                yield 'mcp files'
            finally:
                self.events.append('cleanup mcp staging')
        with patch.object(headless, 'prepare_install', side_effect=staged), \
                patch.object(core, 'install', side_effect=OSError('python install failed')):
            self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.events, ['build', 'cleanup mcp staging'])

    def test_all_build_options_are_forwarded(self):
        self.assertEqual(self.invoke('install', '--offline', '--build-jobs', '2',
                                    '--ghidra-source', 'source dir', '--sdk-dir', 'sdk dir',
                                    '--native-dir', 'native dir'), 0)
        args = ghidra.prepare_install.call_args.args
        self.assertEqual(args[2:], (True, None, 2, Path('source dir'), Path('sdk dir')))
        headless.prepare_install.assert_called_once_with(self.root, self.root / 'cache', True, Path('native dir'))
        headless.install_prepared.assert_called_once_with(self.root, 'staged mcp')

    def test_invalid_skip_combinations_fail_before_changes(self):
        self.assertEqual(self.invoke('ghidrainstall', '--skip-ghidra'), 1)
        self.assertEqual(self.invoke('install', '--skip-ghidra', '--ghidra-artifact', 'artifact'), 1)
        self.assertEqual(self.invoke('headlessinstall', '--skip-mcp'), 1)
        self.assertEqual(self.invoke('install', '--skip-mcp', '--native-dir', 'native'), 1)
        self.assertEqual(self.invoke('verify', '--native-dir', 'native'), 1)
        self.assertEqual(self.events, [])

    def test_download_includes_sources_and_needs_no_ida_directory(self):
        with patch.object(downloads, 'fetch') as fetch, patch.object(ghidra, 'download') as download:
            self.assertEqual(cli.main(['download', '--cache-dir', str(self.root), '--offline']), 0)
            self.assertEqual(fetch.call_count, len(downloads.ASSETS))
            download.assert_called_once_with(self.root, True, None, None)
            headless.download.assert_called_once_with(self.root, True)

    def test_download_skip_does_not_fetch_sources(self):
        with patch.object(downloads, 'fetch'), patch.object(ghidra, 'download') as download:
            self.assertEqual(cli.main(['download', '--skip-ghidra']), 0)
            download.assert_not_called()
            headless.download.assert_called_once()

    def test_download_skip_mcp_does_not_fetch_mcp_assets(self):
        with patch.object(downloads, 'fetch'), patch.object(ghidra, 'download'):
            self.assertEqual(cli.main(['download', '--skip-mcp']), 0)
        headless.download.assert_not_called()

    def test_verify_checks_both_installed_components(self):
        with patch.object(core, 'verify') as python_verify, \
                patch.object(ghidra, 'active', return_value=True), patch.object(ghidra, 'verify') as verify:
            self.assertEqual(self.invoke('verify'), 0)
            python_verify.assert_called_once_with(self.root)
            verify.assert_called_once_with(self.root)

    def test_uninstall_removes_plugin_before_python(self):
        with patch.object(ghidra, 'active', return_value=True), \
                patch.object(core, 'read_manifest', return_value={'status': 'installed'}), \
                patch.object(core, 'verify_files'), \
                patch.object(ghidra, 'uninstall', side_effect=lambda *a: self.events.append('remove plugin')), \
                patch.object(core, 'uninstall', side_effect=lambda *a: self.events.append('remove python')):
            self.assertEqual(self.invoke('uninstall'), 0)
            self.assertEqual(self.events, ['remove plugin', 'remove python'])

    def test_verify_includes_installed_headless(self):
        path = self.root / headless.MANIFEST
        path.parent.mkdir(); path.write_text('{}')
        with patch.object(core, 'verify'), patch.object(ghidra, 'active', return_value=False), \
                patch.object(headless, 'verify') as verify:
            self.assertEqual(self.invoke('verify'), 0)
            verify.assert_called_once_with(self.root)

    def test_uninstall_removes_headless_before_other_components(self):
        path = self.root / headless.MANIFEST
        path.parent.mkdir(); path.write_text('{}')
        with patch.object(core, 'read_manifest', return_value={'status': 'installed'}), \
                patch.object(core, 'verify_files'), patch.object(ghidra, 'active', return_value=True), \
                patch.object(headless, 'check_removal'), \
                patch.object(headless, 'uninstall', side_effect=lambda *a: self.events.append('remove mcp')), \
                patch.object(ghidra, 'uninstall', side_effect=lambda *a: self.events.append('remove plugin')), \
                patch.object(core, 'uninstall', side_effect=lambda *a: self.events.append('remove python')):
            self.assertEqual(self.invoke('uninstall'), 0)
        self.assertEqual(self.events, ['remove mcp', 'remove plugin', 'remove python'])

    def test_uninstall_conflicts_preserve_all_components(self):
        path = self.root / headless.MANIFEST
        path.parent.mkdir(); path.write_text('{}')
        with patch.object(core, 'read_manifest', return_value={'status': 'installed'}), \
                patch.object(core, 'verify_files'), patch.object(ghidra, 'active', return_value=True), \
                patch.object(headless, 'check_removal', side_effect=ValueError('modified file')), \
                patch.object(headless, 'uninstall') as remove_mcp, \
                patch.object(ghidra, 'uninstall') as remove_plugin, \
                patch.object(core, 'uninstall') as remove_python:
            self.assertEqual(self.invoke('uninstall'), 1)
        remove_mcp.assert_not_called(); remove_plugin.assert_not_called(); remove_python.assert_not_called()

    def test_separate_gui_mcp_is_preserved_by_combined_uninstall(self):
        path = self.root / '.ida-free-mcp/manifest.json'
        path.parent.mkdir(); path.write_text('{}')
        with patch.object(headless, 'uninstall') as remove_mcp, patch.object(core, 'uninstall') as remove_python:
            self.assertEqual(self.invoke('uninstall'), 1)
        remove_mcp.assert_not_called(); remove_python.assert_not_called()


if __name__ == '__main__':
    unittest.main()
