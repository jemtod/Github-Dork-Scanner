import contextlib
import csv
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests
import main as module
from main import GitHubDorkScanner, ScannerError


def response(status=200, payload=None, headers=None):
    result = Mock(status_code=status, headers=headers or {}, reason='API error')
    result.json.return_value = payload if payload is not None else {'total_count': 0, 'items': []}
    return result


def item(path='config/.env', fragment='PASSWORD=test-only'):
    return {'repository': {'full_name': 'example/project'}, 'name': path.split('/')[-1],
            'path': path, 'sha': 'abc', 'html_url': 'https://github.com/example/project/blob/main/' + path,
            'text_matches': [{'property': 'content', 'fragment': fragment},
                             {'property': 'path', 'fragment': 'config/.env'}]}


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.scanner = GitHubDorkScanner('test-only-token')
        self.scanner.session.close()
        self.scanner.session = Mock()
        self.scanner.progress = False
        self.scanner.delay = 0
        self.sleep = patch.object(module.time, 'sleep').start()
        self.addCleanup(patch.stopall)
        self.stderr = contextlib.redirect_stderr(io.StringIO())
        self.stderr.__enter__()
        self.addCleanup(self.stderr.__exit__, None, None, None)

    def test_request_parameters_and_text_match_header(self):
        actual = GitHubDorkScanner('test-token')
        self.addCleanup(actual.session.close)
        self.assertIn('text-match', actual.session.headers['Accept'])
        self.assertEqual(actual.session.headers['Authorization'], 'Bearer test-token')
        self.scanner.session.get.return_value = response()
        self.scanner.search_code('filename:.env repo:example/project', 2)
        self.assertEqual(self.scanner.session.get.call_args.kwargs['params'], {
            'q': 'filename:.env repo:example/project', 'page': 2, 'per_page': 100})
        self.assertFalse(self.scanner.session.get.call_args.kwargs['allow_redirects'])

    def test_authentication_fails_without_retry(self):
        self.scanner.session.get.return_value = response(401)
        with self.assertRaises(ScannerError) as caught:
            self.scanner.search_code('test')
        self.assertTrue(caught.exception.fatal)
        self.assertEqual(self.scanner.session.get.call_count, 1)

    def test_rate_limit_retry(self):
        self.scanner.session.get.side_effect = [
            response(429, {'message': 'slow down'}, {'Retry-After': '2'}), response()]
        self.scanner.search_code('test')
        self.sleep.assert_any_call(3.0)
        self.assertEqual(self.scanner.session.get.call_count, 2)

    def test_reset_header_and_max_wait(self):
        self.scanner.max_wait = 10
        self.scanner.session.get.return_value = response(
            403, {'message': 'rate limit'},
            {'X-RateLimit-Remaining': '0', 'X-RateLimit-Reset': str(module.time.time() + 100)})
        with self.assertRaises(ScannerError) as caught:
            self.scanner.search_code('test')
        self.assertTrue(caught.exception.fatal)
        self.sleep.assert_not_called()

    def test_success_exhausts_limit_and_waits_before_next_page(self):
        with patch.object(module.time, 'time', return_value=1000):
            self.scanner.session.get.side_effect = [
                response(headers={'X-RateLimit-Remaining': '0',
                                  'X-RateLimit-Reset': '1010',
                                  'X-RateLimit-Limit': '10'}), response()]
            self.scanner.search_code('test', 1)
            self.assertGreaterEqual(self.scanner.delay, 6.1)
            self.scanner.search_code('test', 2)
            self.sleep.assert_any_call(11.0)

    def test_interrupt_exports_collected_results(self):
        with patch.object(module, 'GitHubDorkScanner') as factory:
            scanner = factory.return_value
            scanner.results = [{'repository': 'example/project'}]
            scanner.scan_dorks.side_effect = KeyboardInterrupt()
            code = module.main(['--dork', 'test', '--export', 'json'])
            self.assertEqual(code, 130)
            scanner.export_results.assert_called_once_with(scanner.results, 'json')
            scanner.session.close.assert_called_once()

    def test_secondary_limit_waits_at_least_minute(self):
        self.scanner.session.get.side_effect = [
            response(403, {'message': 'secondary rate limit'}), response()]
        self.scanner.search_code('test')
        self.sleep.assert_any_call(60)

    def test_permission_error_is_not_retried(self):
        self.scanner.session.get.return_value = response(403, {'message': 'Resource not accessible'})
        with self.assertRaises(ScannerError):
            self.scanner.search_code('test')
        self.assertEqual(self.scanner.session.get.call_count, 1)

    def test_transient_errors_retried_and_bounded(self):
        self.scanner.max_retries = 1
        self.scanner.session.get.side_effect = requests.Timeout()
        with self.assertRaises(ScannerError):
            self.scanner.search_code('test')
        self.assertEqual(self.scanner.session.get.call_count, 2)
        self.scanner.session.get.side_effect = [response(503), response()]
        self.scanner.search_code('test')

    def test_invalid_json_and_invalid_query(self):
        bad = response()
        bad.json.side_effect = ValueError('bad json')
        self.scanner.session.get.return_value = bad
        with self.assertRaises(ScannerError):
            self.scanner.search_code('test')
        for page in [0, 11]:
            with self.assertRaises(ValueError):
                self.scanner.search_code('test', page)
        with self.assertRaises(ValueError):
            self.scanner.search_code(' ')

    def test_pagination_cap_and_deduplication(self):
        self.scanner.search_code = Mock(side_effect=lambda query, page: {
            'total_count': 2000, 'items': [item(f'{page}/{n}.env') for n in range(100)]})
        results = self.scanner.scan_dorks(['first', 'second', 'first'])
        self.assertEqual(len(results), 1000)
        self.assertEqual(self.scanner.search_code.call_count, 20)
        self.assertEqual(results[0]['queries'], ['first', 'second'])
        self.assertEqual(results[0]['content_matches'], ['PASSWORD=test-only'])
        self.assertEqual(max(call.args[1] for call in self.scanner.search_code.call_args_list), 10)

    def test_configurable_cap(self):
        self.scanner.max_results = 101
        self.scanner.search_code = Mock(side_effect=lambda q, p: {
            'total_count': 500, 'items': [item(f'{p}/{n}') for n in range(100)]})
        self.assertEqual(len(self.scanner.scan_dorks(['test'])), 101)
        self.assertEqual(self.scanner.search_code.call_count, 2)

    def test_filters_use_content_only(self):
        self.scanner.repo_filter = 'EXAMPLE/'
        self.scanner.filename_filter = '.ENV'
        self.scanner.content_filter = 'password='
        self.scanner.search_code = Mock(return_value={'total_count': 1, 'items': [item()]})
        self.assertEqual(len(self.scanner.scan_dorks(['test'])), 1)
        self.scanner.content_filter = 'config/'
        self.assertEqual(self.scanner.scan_dorks(['test']), [])

    def test_query_error_continues_and_incomplete_sets_error(self):
        self.scanner.search_code = Mock(side_effect=[ScannerError('invalid query'), {
            'total_count': 1, 'items': [item()], 'incomplete_results': True}])
        self.assertEqual(len(self.scanner.scan_dorks(['invalid', 'valid'])), 1)
        self.assertEqual(len(self.scanner.errors), 2)

    def test_export_roundtrip_and_formula_protection(self):
        self.scanner.search_code = Mock(return_value={'total_count': 1, 'items': [item(fragment='=1+1')]})
        results = self.scanner.scan_dorks(['test'])
        with tempfile.TemporaryDirectory() as folder:
            self.scanner.output_path = str(Path(folder) / 'results.json')
            path = self.scanner.export_results(results, 'json')
            self.assertEqual(json.loads(Path(path).read_text()), results)
            with self.assertRaises(FileExistsError):
                self.scanner.export_results(results, 'json')
            self.scanner.output_path = str(Path(folder) / 'results.csv')
            path = self.scanner.export_results(results, 'csv')
            with open(path, newline='') as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(rows[0]['content_matches'], "'=1+1")
            self.scanner.output_path = str(Path(folder) / 'empty.csv')
            path = self.scanner.export_results([], 'csv')
            self.assertIn('repository,filename,path', Path(path).read_text())

    def test_terminal_control_characters_removed(self):
        self.assertNotIn('\x1b', module.terminal_text('\x1b[2Jhello'))

    def test_cli_combines_sources_and_repo_queries(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'dorks.txt'
            source.write_text('# comment\nfilename:.env\n\n', encoding='utf-8')
            with patch.object(module, 'GitHubDorkScanner') as factory:
                scanner = factory.return_value
                scanner.errors = []
                code = module.main(['--dork-file', str(source), '--keyword', 'password',
                                    '--repo', 'example/a', '--repo', 'example/b'])
                self.assertEqual(code, 0)
                queries = scanner.scan_dorks.call_args.args[0]
                self.assertEqual(queries, ['filename:.env password repo:example/a',
                                           'filename:.env password repo:example/b'])
                scanner.session.close.assert_called_once()

    def test_cli_validates_arguments(self):
        for args in [[], ['--output', 'a.json'], ['--dork', 'test', '--delay', 'nan'],
                     ['--dork', 'test', '--max-results', '1001']]:
            with self.assertRaises(SystemExit) as caught:
                module.main(args)
            self.assertEqual(caught.exception.code, 2)

    def test_cli_partial_result_exit_code(self):
        with patch.object(module, 'GitHubDorkScanner') as factory:
            factory.return_value.errors = [{'error': 'partial'}]
            self.assertEqual(module.main(['--dork', 'test']), 1)

    def test_dork_file_has_more_than_fifty_unique_queries(self):
        queries = [line for line in Path('dorks.txt').read_text().splitlines()
                   if line.strip() and not line.startswith('#')]
        self.assertGreaterEqual(len(set(queries)), 50)


if __name__ == '__main__':
    unittest.main()
