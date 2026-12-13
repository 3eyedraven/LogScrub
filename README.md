# LogScrub

LogScrub is a lightweight, offline Python CLI that redacts common PII, credentials, and authentication tokens from text files. It uses only Python's standard library.

## Usage

Redact a single file (writes `sample_dirty_log_sanitized.txt` beside the input):

```powershell
python log_scrub.py sample_dirty_log.txt
```

Choose a custom output file:

```powershell
python log_scrub.py sample_dirty_log.txt -o safe-log.txt
```

Audit findings without writing any files:

```powershell
python log_scrub.py sample_dirty_log.txt --dry-run
```

Sanitize every supported file in a folder into a separate output folder:

```powershell
python log_scrub.py .\logs -o .\logs-sanitized
```

Supported extensions: `.txt`, `.log`, `.json`, `.md`, `.xml`, `.yml`, and `.properties`. Use `--in-place` to overwrite source files or `--keep-ips` to preserve IPv4 addresses. Loopback addresses `127.0.0.1` and `0.0.0.0` are always preserved.
