#!/usr/bin/env python3
"""Search indexed GitHub code and export candidate findings."""
import argparse
import csv
import json
import math
import os
from pathlib import Path
import re
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests
from colorama import Fore, Style, init

DEFAULT_DORKS = [
    'filename:.env', 'filename:config.php dbpassword',
    'filename:wp-config.php', 'filename:id_rsa',
    'filename:credentials.json', 'filename:secrets.yml',
    'extension:sql password', 'filename:settings.py SECRET_KEY',
    'filename:.npmrc _auth', 'filename:.git-credentials',
]


class ScannerError(Exception):
    """A request failed after the configured retries."""

    def __init__(self, message, fatal=False):
        super().__init__(message)
        self.fatal = fatal


def terminal_text(value):
    """Prevent untrusted repository snippets from injecting terminal controls."""
    return ''.join(c if c in '\n\t' or c.isprintable() else '?' for c in str(value))


def csv_text(value):
    """Keep spreadsheet software from treating repository text as a formula."""
    value = str(value)
    if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')):
        return "'" + value
    return value


class GitHubDorkScanner:
    API_URL = 'https://api.github.com/search/code'

    def __init__(self, token=None):
        self.token = token or os.environ.get('GITHUB_TOKEN')
        self.session = requests.Session()
        self.session.headers.update({
            'Accept': 'application/vnd.github.text-match+json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'github-dork-scanner/1.0',
        })
        if self.token:
            self.session.headers['Authorization'] = f'Bearer {self.token}'
        self.delay = 6.1
        self.timeout = 30.0
        self.max_retries = 3
        self.max_wait = 900.0
        self.max_results = 1000
        self.repo_filter = None
        self.filename_filter = None
        self.content_filter = None
        self.output_path = None
        self.progress = True
        self.results = []
        self.errors = []
        self._next_request_at = 0.0
        self._rate_reset_at = 0.0
        init(autoreset=True, strip=not sys.stdout.isatty())

    def _message(self, message, color=Fore.YELLOW):
        # Strip any token echoed back by an upstream error.
        if self.token:
            message = str(message).replace(self.token, '[REDACTED]')
        color = color if sys.stderr.isatty() else ''
        reset = Style.RESET_ALL if color else ''
        print(color + terminal_text(message) + reset, file=sys.stderr, flush=True)

    def _wait(self, seconds):
        seconds = max(0.0, seconds)
        if seconds > self.max_wait:
            raise ScannerError(
                f'Waktu tunggu {seconds:.0f}s melebihi --max-wait {self.max_wait:g}s. '
                'Coba lagi setelah rate limit direset.', fatal=True)
        if seconds > 0:
            if self.progress and seconds >= 1:
                self._message(f'[WAIT] Menunggu {seconds:.1f} detik.')
            time.sleep(seconds)

    @staticmethod
    def _header_number(headers, name, default=0.0):
        try:
            value = float(headers.get(name, default))
            return value if math.isfinite(value) else default
        except (TypeError, ValueError):
            return default

    def _retry_delay(self, response, attempt):
        headers = response.headers
        retry_after = headers.get('Retry-After')
        if retry_after is not None:
            try:
                seconds = float(retry_after)
                if math.isfinite(seconds):
                    return max(0, seconds) + 1
            except (ValueError, TypeError):
                try:
                    return max(0, parsedate_to_datetime(retry_after).timestamp() - time.time()) + 1
                except (ValueError, TypeError, OverflowError):
                    pass
        if headers.get('X-RateLimit-Remaining') == '0':
            reset = self._header_number(headers, 'X-RateLimit-Reset')
            if reset > time.time():
                return reset - time.time() + 1
        return (60 if response.status_code in (403, 429) else 2) * (2 ** attempt)

    def search_code(self, query, page=1):
        """Return a GitHub search page; retry transient errors with bounded waits."""
        if not isinstance(query, str) or not query.strip():
            raise ValueError('Query tidak boleh kosong.')
        if not 1 <= page <= 10:
            raise ValueError('Page harus antara 1 dan 10 (100 hasil per halaman).')
        for attempt in range(self.max_retries + 1):
            wait = max(self._next_request_at - time.monotonic(),
                       self._rate_reset_at - time.time(), 0)
            self._wait(wait)
            self._next_request_at = time.monotonic() + self.delay
            try:
                response = self.session.get(
                    self.API_URL, params={'q': query, 'page': page, 'per_page': 100},
                    timeout=self.timeout, allow_redirects=False)
            except requests.RequestException as exc:
                if attempt == self.max_retries:
                    raise ScannerError(f'Koneksi gagal ({type(exc).__name__}).') from exc
                self._message(f'[WARN] Koneksi gagal; retry {attempt + 1}/{self.max_retries}.')
                self._wait(2 ** (attempt + 1))
                continue
            if response.headers.get('X-RateLimit-Remaining') == '0':
                self._rate_reset_at = self._header_number(
                    response.headers, 'X-RateLimit-Reset') + 1
            limit = self._header_number(response.headers, 'X-RateLimit-Limit')
            if limit > 0:
                self.delay = max(self.delay, 60.0 / limit + 0.1)
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            message = payload.get('message', response.reason) if isinstance(payload, dict) else response.reason
            if response.status_code == 200:
                if (not isinstance(payload, dict) or not isinstance(payload.get('items'), list)
                        or not isinstance(payload.get('total_count'), int)
                        or payload['total_count'] < 0
                        or any(not isinstance(item, dict) for item in payload['items'])):
                    raise ScannerError('Respons JSON GitHub tidak memiliki struktur pencarian yang valid.')
                return payload
            if response.status_code == 401:
                raise ScannerError('Autentikasi gagal. Gunakan PAT valid melalui GITHUB_TOKEN atau --token.', fatal=True)
            rate_limited = response.status_code == 429 or (
                response.status_code == 403 and (
                    response.headers.get('X-RateLimit-Remaining') == '0'
                    or 'Retry-After' in response.headers
                    or 'rate limit' in str(message).lower()
                    or 'abuse' in str(message).lower()))
            if rate_limited or response.status_code in (500, 502, 503, 504):
                if attempt == self.max_retries:
                    raise ScannerError(f'HTTP {response.status_code}: {message}', fatal=rate_limited)
                seconds = self._retry_delay(response, attempt)
                self._message(f'[WARN] HTTP {response.status_code}; retry {attempt + 1}/{self.max_retries}.')
                self._wait(seconds)
                continue
            raise ScannerError(f'HTTP {response.status_code}: {message}',
                               fatal=response.status_code == 403)
        raise ScannerError('Request gagal.')

    def _matches(self, repository, filename, fragments):
        return (not self.repo_filter or self.repo_filter.casefold() in repository.casefold()) and (
            not self.filename_filter or self.filename_filter.casefold() in filename.casefold()) and (
            not self.content_filter or any(self.content_filter.casefold() in fragment.casefold()
                                           for fragment in fragments))

    def scan_dorks(self, dorks_list):
        """Scan up to 1,000 indexed files per query and deduplicate by repo/path."""
        dorks = list(dict.fromkeys(q.strip() for q in dorks_list if q.strip()))
        self.results, self.errors = [], []
        seen = {}
        for index, query in enumerate(dorks, 1):
            page = 1
            while page <= math.ceil(self.max_results / 100):
                if self.progress:
                    self._message(f'[SCAN {index}/{len(dorks)}] Page {page}: {query}', Fore.GREEN)
                try:
                    data = self.search_code(query, page)
                except ScannerError as exc:
                    self.errors.append({'query': query, 'page': page, 'error': str(exc)})
                    self._message(f'[WARN] {query}: {exc}')
                    if exc.fatal:
                        return self.results
                    break
                if data.get('incomplete_results'):
                    self.errors.append({'query': query, 'page': page, 'error': 'incomplete_results'})
                    self._message('[WARN] GitHub mengembalikan hasil parsial (incomplete_results).')
                total = data['total_count']
                if page == 1 and total > self.max_results:
                    self._message(f'[WARN] {total} hasil tersedia; dibatasi {self.max_results} per query.')
                remaining = self.max_results - (page - 1) * 100
                for item in data['items'][:remaining]:
                    repository = (item.get('repository') or {}).get('full_name', '')
                    path = item.get('path', '')
                    filename = item.get('name', path.rsplit('/', 1)[-1])
                    fragments = list(dict.fromkeys(
                        match['fragment'] for match in (item.get('text_matches') or [])
                        if match.get('property') == 'content' and isinstance(match.get('fragment'), str)))
                    if not self._matches(repository, filename, fragments):
                        continue
                    key = (repository, path)
                    if key in seen:
                        result = seen[key]
                        if query not in result['queries']:
                            result['queries'].append(query)
                        result['content_matches'] = list(dict.fromkeys(result['content_matches'] + fragments))
                    else:
                        result = {'repository': repository, 'filename': filename, 'path': path,
                                  'content_matches': fragments, 'url': item.get('html_url', ''),
                                  'sha': item.get('sha', ''), 'queries': [query]}
                        seen[key] = result
                        self.results.append(result)
                if not data['items'] or page * 100 >= min(total, self.max_results):
                    break
                page += 1
        return self.results

    def export_results(self, results, format_type):
        """Write UTF-8 JSON or spreadsheet-safe CSV and return the output path."""
        if format_type not in ('json', 'csv'):
            raise ValueError('Format harus json atau csv.')
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        path = Path(self.output_path or f'github_dork_results_{stamp}.{format_type}')
        # Exclusive creation avoids accidentally overwriting previous findings.
        with path.open('x', encoding='utf-8', newline='') as handle:
            if format_type == 'json':
                json.dump(results, handle, ensure_ascii=False, indent=2)
                handle.write('\n')
            else:
                fields = ['repository', 'filename', 'path', 'content_matches', 'url', 'sha', 'queries']
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                for result in results:
                    row = {field: result.get(field, '') for field in fields}
                    for field in ('content_matches', 'queries'):
                        row[field] = '\n'.join(row[field])
                    writer.writerow({field: csv_text(value) for field, value in row.items()})
        self._message(f'[SUCCESS] Hasil disimpan: {path}', Fore.GREEN)
        return str(path)

    def display_results(self, results):
        for result in results:
            print(Fore.RED + '[FOUND] Repository: ' + terminal_text(result['repository']))
            print('[FILE] Path: /' + terminal_text(result['path'].lstrip('/')))
            fragments = result['content_matches'] or ['(GitHub tidak menyediakan cuplikan konten)']
            for fragment in fragments:
                print(Fore.RED + '[MATCH] Content: ' + terminal_text(fragment))
            print('[URL] ' + terminal_text(result['url']))
            print('-' * 40)
        self._message(f'[SUCCESS] {len(results)} file kandidat unik ditemukan.', Fore.GREEN)


def finite_float(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError('Harus berupa angka positif yang finite.')
    return number


def build_parser():
    parser = argparse.ArgumentParser(description='Cari kandidat kebocoran konfigurasi pada kode GitHub.')
    parser.add_argument('--dork', action='append', default=[], help='Query; dapat diulang.')
    parser.add_argument('--dork-file', action='append', default=[], metavar='FILE', help='File UTF-8, satu query per baris.')
    parser.add_argument('--default-dorks', action='store_true', help='Gunakan 10 query bawaan.')
    parser.add_argument('--keyword', help='Keyword pencarian tambahan atau query mandiri.')
    parser.add_argument('--extension', help='Qualifier extension, misalnya py atau .env.')
    parser.add_argument('--path', help='Qualifier path, misalnya config.')
    parser.add_argument('--repo', action='append', default=[], metavar='OWNER/REPO',
                        help='Batasi ke repo tertentu; ulangi untuk mencari tiap repo secara terpisah.')
    parser.add_argument('--filter-repo', help='Filter substring nama repo dari hasil, case-insensitive.')
    parser.add_argument('--filter-filename', help='Filter substring nama file dari hasil, case-insensitive.')
    parser.add_argument('--filter-content', help='Filter substring cuplikan konten, case-insensitive.')
    parser.add_argument('--token', help='PAT GitHub; disarankan menggunakan environment GITHUB_TOKEN.')
    parser.add_argument('--export', choices=['json', 'csv'], help='Format ekspor hasil.')
    parser.add_argument('--output', help='Nama file ekspor baru (tidak menimpa file yang ada).')
    parser.add_argument('--delay', type=finite_float, default=6.1, help='Jeda minimum request dalam detik (default 6.1).')
    parser.add_argument('--timeout', type=finite_float, default=30, help='Timeout koneksi/baca request (default 30s).')
    parser.add_argument('--max-wait', type=finite_float, default=900, help='Batas sekali tunggu rate limit (default 900s).')
    parser.add_argument('--max-retries', type=int, default=3, help='Retry tambahan per request (default 3).')
    parser.add_argument('--max-results', type=int, default=1000, help='Batas file per query, sebelum filter (1..1000).')
    parser.add_argument('--no-progress', action='store_true', help='Sembunyikan indikator kemajuan dan pesan tunggu.')
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output and not args.export:
        parser.error('--output memerlukan --export.')
    if not 1 <= args.max_results <= 1000 or args.max_retries < 0:
        parser.error('--max-results harus 1..1000 dan --max-retries harus >= 0.')
    dorks = list(args.dork)
    for name in args.dork_file:
        try:
            dorks.extend(line.strip() for line in Path(name).read_text(encoding='utf-8-sig').splitlines()
                         if line.strip() and not line.lstrip().startswith('#'))
        except (OSError, UnicodeError) as exc:
            parser.error(f'Tidak dapat membaca file dork {name}: {exc}')
    if args.default_dorks:
        dorks.extend(DEFAULT_DORKS)
    dorks = [q.strip() for q in dorks if q.strip()]
    if not dorks:
        if args.keyword or args.extension or args.path:
            dorks = ['']
        else:
            parser.error('Gunakan --dork, --dork-file, --default-dorks, --keyword, --extension, atau --path.')
    for repo in args.repo:
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
            parser.error('--repo harus berbentuk OWNER/REPO.')
    suffix = []
    if args.keyword:
        suffix.append(args.keyword)
    for qualifier, value in [('extension', args.extension), ('path', args.path)]:
        if value:
            value = value.lstrip('.') if qualifier == 'extension' else value
            if not value or any(c.isspace() or c == '"' for c in value):
                parser.error(f'--{qualifier} tidak boleh kosong, mengandung spasi atau tanda kutip.')
            suffix.append(f'{qualifier}:{value}')
    queries = [' '.join(filter(None, [query, *suffix, f'repo:{repo}' if repo else '']))
               for query in dorks for repo in (args.repo or [None])]
    scanner = GitHubDorkScanner(args.token)
    scanner.delay, scanner.timeout = args.delay, args.timeout
    scanner.max_retries, scanner.max_wait = args.max_retries, args.max_wait
    scanner.max_results, scanner.output_path = args.max_results, args.output
    scanner.repo_filter, scanner.filename_filter = args.filter_repo, args.filter_filename
    scanner.content_filter, scanner.progress = args.filter_content, not args.no_progress
    if not scanner.token:
        scanner._message('[WARN] Token belum diatur. GitHub Search Code umumnya memerlukan autentikasi; HTTP 401 akan menghentikan scan.')
    try:
        scanner.scan_dorks(queries)
        scanner.display_results(scanner.results)
        if args.export:
            scanner.export_results(scanner.results, args.export)
        if scanner.errors:
            scanner._message(f'[WARN] Scan parsial/gagal: {len(scanner.errors)} masalah. Exit status 1.')
        return 1 if scanner.errors else 0
    except KeyboardInterrupt:
        scanner._message('[WARN] Scan dihentikan; hasil yang terkumpul akan diekspor bila diminta.')
        if args.export:
            try:
                scanner.export_results(scanner.results, args.export)
            except (OSError, ValueError) as exc:
                scanner._message(f'[WARN] Ekspor gagal: {exc}')
        return 130
    except (OSError, ValueError) as exc:
        scanner._message(f'[ERROR] {exc}')
        return 1
    finally:
        scanner.session.close()


if __name__ == '__main__':
    sys.exit(main())
