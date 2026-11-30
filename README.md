# GitHub Dork Scanner

Find configuration files and potential secret exposure in indexed GitHub code, directly from your terminal.

GitHub Dork Scanner is a Python CLI for repository audits. Run a custom search, load a list of dorks, or use the built-in queries, then review matching file paths and content snippets. Export the findings to JSON for further processing or CSV for review.

**75 queries in `dorks.txt` · 10 built-in dorks · JSON and CSV export**

[Quick start](#quick-start) · [Usage](#usage) · [CLI reference](#cli-reference) · [Testing](#testing) · [Troubleshooting](#troubleshooting)

> Use this tool on repositories you own or are authorized to audit. A matching file or snippet is a candidate finding; it does not establish that a credential is real or active.

## What the tool does

| Capability | How it works |
| --- | --- |
| Multiple search queries | Repeat `--dork`, load one or more query files, or combine sources. |
| Repository scope | Use `--repo OWNER/REPO` to narrow each search; repeat it for multiple repositories. |
| Targeted searches | Search by keyword, file extension, or path using GitHub qualifiers. |
| Result filters | Filter repository names, filenames, and returned content snippets locally. |
| Pagination | Retrieve up to 1,000 indexed results per query, with a configurable lower cap. |
| Deduplication | Combine files found by multiple queries and retain their matching query history. |
| Export | Save UTF-8 JSON or CSV, including file URLs and available content matches. |
| Request handling | Pace requests, follow rate-limit headers, and retry transient failures. |
| Terminal feedback | Show the active query and page, wait messages, and colored results. |

The scanner uses GitHub's REST Search Code endpoint. It searches GitHub's index and displays the content snippets returned by the API. It does not clone repositories or download full file contents.

## Quick start

### 1. Install

Requirements: **Python 3.9+**, `pip`, and internet access for live searches.

Clone the repository, then run the installation commands from its directory:

```bash
git clone https://github.com/jemtod/Github-Dork-Scanner.git
cd Github-Dork-Scanner
```

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Windows PowerShell**

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

The runtime dependencies are `requests` and `colorama`. CLI parsing, JSON/CSV handling, and request timing use the Python standard library.

### 2. Configure a GitHub token

Use a GitHub Personal Access Token with access to the repositories you intend to search. The scanner reads `GITHUB_TOKEN` automatically. These prompts keep the entered token out of the command text in your shell history.

**Bash**

```bash
read -rsp 'GitHub PAT: ' GITHUB_TOKEN; echo
export GITHUB_TOKEN
```

**PowerShell**

```powershell
$pat = Read-Host 'GitHub PAT' -AsSecureString
$env:GITHUB_TOKEN = [System.Net.NetworkCredential]::new('', $pat).Password
Remove-Variable pat
```

`--token` is also supported and takes precedence over the environment variable, but command-line arguments can appear in process listings. Keep tokens and exported findings out of version control.

### 3. Run a search

Set the repository below to a repository you are authorized to audit.

**Bash**

```bash
read -rp 'Repository (owner/name): ' AUDIT_REPO
python main.py --dork 'filename:.env' --repo "$AUDIT_REPO" --export json
```

**PowerShell**

```powershell
$auditRepo = Read-Host 'Repository (owner/name)'
python main.py --dork 'filename:.env' --repo $auditRepo --export json
```

The scanner prints any candidate findings and creates a timestamped JSON file in the current directory. Zero matches is also a valid result.

## Usage

The examples below work after activation of the virtual environment. Add `--repo OWNER/REPO` with your audit repository to narrow any query. Repository names used in examples demonstrate syntax and do not imply that those repositories contain exposed secrets.

### Choose your query source

Run one dork:

```bash
python main.py --dork 'filename:.env'
```

Run several queries in one invocation:

```bash
python main.py --dork 'filename:.env' --dork 'filename:settings.py SECRET_KEY'
```

Load the **75-query collection** or use the **10 built-in dorks**:

```bash
python main.py --dork-file dorks.txt
python main.py --default-dorks
```

Query files use one query per line. Blank lines and lines beginning with `#` are ignored. Sources can be combined; duplicate query strings run once.

The built-in dorks look for `.env`, `config.php`, `wp-config.php`, `id_rsa`, `credentials.json`, `secrets.yml`, SQL password references, Django `SECRET_KEY`, npm authentication settings, and `.git-credentials`. The larger query file also covers cloud configuration, Terraform state, package registries, and deployment settings.

### Narrow the search

Use GitHub qualifiers through the CLI:

```bash
python main.py --keyword password --extension py --path config
```

Limit a query to one or more repositories:

```bash
python main.py --keyword password --repo octocat/Hello-World
python main.py --keyword password --repo octocat/Hello-World --repo octocat/Spoon-Knife
```

Each `--repo` creates a separate query for that repository. `--keyword`, `--extension`, and `--path` are appended to every selected dork. Without a dork source, they form a standalone search. Use `--dork` directly for more complex GitHub query syntax.

### Filter returned findings

```bash
python main.py --dork 'filename:config.php' --filter-filename config --filter-content dbpassword
```

`--filter-repo`, `--filter-filename`, and `--filter-content` perform case-insensitive substring checks. All supplied filters must match. `--filter-repo` filters returned results; `--repo` narrows the actual API query.

Content filtering checks only the **content snippets returned by GitHub**. A file is excluded if the requested text is absent from those snippets, even when it might appear elsewhere in the full file.

### Export results

```bash
python main.py --dork 'filename:.env' --export json
python main.py --dork 'filename:.env' --export csv --output findings.csv
```

Without `--output`, the filename includes a UTC timestamp. Existing files are never overwritten; choose a new filename to export again. `--output` requires `--export`.

| Export field | Contents |
| --- | --- |
| `repository` | Repository full name, such as `example/project`. |
| `filename` | Matching file's name. |
| `path` | File path within the repository. |
| `content_matches` | Unique content snippets returned by GitHub. |
| `url` | GitHub URL for the matching file. |
| `sha` | File SHA supplied by the search response. |
| `queries` | Queries that matched the file. |

JSON stores a list of objects and retains snippets as text arrays. CSV joins array values with newlines inside quoted cells. Potential spreadsheet formulas receive a leading apostrophe in CSV; JSON retains the original text.

### Control scan size and timing

```bash
python main.py --default-dorks --max-results 100 --delay 7 --max-retries 3 --max-wait 300
```

`--max-results` caps API items per query **before** local filtering and deduplication. `--max-wait` limits each individual wait, rather than the total scan duration. Use `--no-progress` to hide query/page and wait indicators; warnings and summaries remain visible.

## Reading the output

Illustrative finding using a dummy value:

```text
[FOUND] Repository: example/project
[FILE] Path: /config/.env
[MATCH] Content: API_KEY=test-only-not-a-real-key
[URL] https://github.com/example/project/blob/main/config/.env
----------------------------------------
```

Matches appear in red, warnings in yellow, and success messages in green on compatible terminals. Progress messages show the active query and page. Findings go to stdout; progress, warnings, and summaries go to stderr. Redirected output has color disabled.

If GitHub supplies no content snippet, the scanner prints a message explaining that the snippet is unavailable. The current CLI messages are in Indonesian; this README documents the commands in English.

## Authentication, rate limits, and coverage

GitHub documents a **10-request-per-minute limit for Search Code** and requires authentication for that endpoint. The general authenticated search limit of 30 requests per minute does not apply to code search. See the [official Search API documentation](https://docs.github.com/en/rest/search/search#rate-limit).

The scanner starts with a 6.1-second request interval. API headers can increase that interval. It honors `Retry-After` and `X-RateLimit-Reset`, uses backoff for secondary rate limits and transient failures, and stops retrying after the configured limit. See [GitHub's rate-limit handling guidance](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#handle-rate-limit-errors-appropriately).

GitHub's fine-grained-token section also mentions unauthenticated access to public resources. The scanner therefore permits a tokenless attempt with a warning, but a `401` response stops the scan. Configure a valid PAT for normal use.

Search coverage follows GitHub's index: only the default branch is considered, searchable files have size restrictions, and each query exposes at most 1,000 results. A narrower repository or keyword query can make review more useful. Consult the [Search Code restrictions](https://docs.github.com/en/rest/search/search#search-code) for details.

Findings can include examples, fixtures, variable names, or encrypted files. The scanner does not validate credentials or establish that a secret is usable. An API response with `incomplete_results` is reported as partial.

## CLI reference

```bash
python main.py --help
```

| Option | Purpose | Default |
| --- | --- | --- |
| `--dork QUERY` | Add a query; repeatable. | None |
| `--dork-file FILE` | Load a UTF-8 query file; repeatable. | None |
| `--default-dorks` | Add the 10 built-in queries. | Off |
| `--keyword TEXT` | Add search keywords. | None |
| `--extension EXT` | Add an extension qualifier, such as `py`. | None |
| `--path PATH` | Add a path qualifier. | None |
| `--repo OWNER/REPO` | Scope API searches to a repository; repeatable. | None |
| `--filter-repo TEXT` | Filter returned repository names. | None |
| `--filter-filename TEXT` | Filter returned filenames. | None |
| `--filter-content TEXT` | Filter returned content snippets. | None |
| `--token TOKEN` | Supply a PAT instead of using the environment. | `GITHUB_TOKEN` |
| `--export json\|csv` | Export collected findings. | Off |
| `--output FILE` | Set a new export filename. | Timestamped filename |
| `--delay SECONDS` | Set the minimum interval between requests. | `6.1` |
| `--timeout SECONDS` | Set the request connection/read timeout. | `30` |
| `--max-retries N` | Set additional retry attempts per request. | `3` |
| `--max-wait SECONDS` | Cap a single wait. | `900` |
| `--max-results N` | Cap retrieved items per query, from 1 to 1,000. | `1000` |
| `--no-progress` | Hide scan and wait indicators. | Off |

## Testing

Run the local test suite without a token:

```bash
python -m unittest discover -s tests -v
```

The suite currently contains **20 tests** covering authentication errors, request parameters, pagination, deduplication, filtering, retry handling, rate-limit waits, CLI validation, export formats, and saving collected findings on interruption.

### Captured test run

![Captured unittest run showing 20 tests completed successfully with exit status zero](docs/assets/test-run.png)

*Terminal-style rendering of actual local test output, captured on November 30, 2026. The complete verbose output is available in the [test log](docs/assets/test-output.txt). HTTP responses and sleep calls are mocked: this run verifies local behavior and does not demonstrate a live GitHub scan.*

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `401` authentication failure | Set a valid `GITHUB_TOKEN` or pass a valid PAT with `--token`. |
| `403` permission failure | Check token access to the target repository. Permission failures stop the scan. |
| `403` or `429` rate limit | Let the scanner wait. If the wait exceeds `--max-wait`, retry later or increase that setting. |
| `422` query failure | Check query syntax and repository access. Add a content keyword and narrow the scope. |
| No findings | Check query scope, local filters, index coverage, and token access. Zero results does not establish that the repository is free of secrets. |
| Partial results | Review warnings for failed queries or GitHub's `incomplete_results` flag. |
| Export file already exists | Use a different `--output` name or let the scanner create a timestamped file. |
| Missing Python dependency | Activate the virtual environment and run `python -m pip install -r requirements.txt`. |

Exit statuses:

| Code | Meaning |
| --- | --- |
| `0` | Completed, including searches with zero matches. |
| `1` | Failed or partial scan, or an export error. |
| `2` | Invalid command-line arguments. |
| `130` | Interrupted with Ctrl+C. |

When export is requested, the scanner attempts to save findings already collected after a partial scan or Ctrl+C.

## Use as a Python module

```python
from main import GitHubDorkScanner

scanner = GitHubDorkScanner()  # Reads GITHUB_TOKEN from the environment.
try:
    results = scanner.scan_dorks([
        'password extension:py repo:octocat/Hello-World',
    ])
    scanner.display_results(results)
    scanner.export_results(results, 'json')
    if scanner.errors:
        print(scanner.errors)
finally:
    scanner.session.close()
```

`search_code(query, page=1)` returns one API page and raises `ScannerError` when a request fails. `scan_dorks(dorks_list)` returns findings and records scan issues in `scanner.errors`. `export_results(results, format_type)` returns the written path. `display_results(results)` prints findings.

## Project files

```text
github-dork-scan/
├── main.py                   # CLI entry point and scanner class
├── dorks.txt                 # 75 search queries
├── requirements.txt          # Runtime dependencies
├── README.md
├── LICENSE                   # MIT license
├── docs/
│   └── assets/
│       ├── test-run.png       # Rendered captured test output
│       └── test-output.txt    # Complete verbose test log
└── tests/
    └── test_scanner.py        # Local tests with mocked HTTP
```

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 jemtod.
