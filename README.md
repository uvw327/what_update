# what_update

A small command line tool that compares two Android APK files and reports which
files inside them were added, removed or modified.

The APKs are treated as plain ZIP archives: no unpacking to disk, no
decompiling, no temporary files. Every entry is streamed through SHA-256, and
the two indexes are compared by full internal path.

## Install

```powershell
cargo build --release
```

The binary is written to `target/release/what_update.exe` (or
`target/release/what_update` on Linux/macOS). Copy it anywhere on your `PATH`.

## Usage

```text
what_update --old <APK> --new <APK> [--ext <EXT>] [--magic <HEX>] [--path <PATH>]
```

| Option    | Required | Description                                                          |
| --------- | -------- | -------------------------------------------------------------------- |
| `--old`   | yes      | Path of the old APK.                                                 |
| `--new`   | yes      | Path of the new APK.                                                 |
| `--ext`   | no       | Comma separated extensions, e.g. `lua` or `png,json,lua`.            |
| `--magic` | no       | Comma separated hex magic bytes, e.g. `FABE` or `FABE,FACE`.         |
| `--path`  | no       | Internal directory prefix, e.g. `/assets/scripts`.                   |

Examples:

```powershell
what_update --old a.apk --new b.apk
what_update --old a.apk --new b.apk --ext=lua
what_update --old a.apk --new b.apk --ext=png,json,lua
what_update --old a.apk --new b.apk --magic=FABE
what_update --old a.apk --new b.apk --path=/assets/scripts
what_update --old a.apk --new b.apk --ext=lua,luac --magic=FABE,FACE --path=/assets/scripts
what_update --old a.apk --new b.apk > diff.txt
```

## Output

Only differences are printed to stdout, one line per file, prefixed with the
status and a single space:

```text
+ /assets/scripts/new.lua
M /assets/scripts/battle.lua
- /assets/scripts/old_activity.lua
M /assets/images/login.png
M /lib/arm64-v8a/libgame.so
```

- `+` file only exists in the new APK
- `-` file only exists in the old APK
- `M` file exists in both APKs with different content

Unchanged files are not printed. Lines are sorted by path, so output is stable
and diff-friendly. Nothing else (no sizes, no hashes, no progress, no summary)
is written to stdout; all diagnostics go to stderr, which makes the tool safe to
use in pipelines and redirections.

Exit codes: `0` on success, non-zero when an input cannot be read, an APK is not
a valid ZIP, an entry fails to decompress or a filter argument is invalid.

## Filters

Filters combine with **AND**; several values inside one filter combine with
**OR**. Unspecified filters are not applied.

### `--ext`

Matches the last extension of the file name, case-insensitively, without
requiring the leading dot. Files without an extension never match.

```text
--ext=lua      /a.lua, /a.LUA        (yes)   /a.bin, /Makefile (no)
--ext=tar      /a.tar.gz             (no, only `gz` counts)
```

### `--magic`

A hex byte string compared against the beginning of the entry content.
Comparison is done on decompressed content, case-insensitively for the hex
input. A file shorter than the magic never matches.

For a modified file either version may match, so a file whose header changed
from `FABE` to `ABCD` is still reported by `--magic=FABE`.

Invalid values (empty, odd length, non-hex characters) are rejected with a
clear error and a non-zero exit code.

### `--path`

Internal directory prefix that respects directory boundaries: `/assets/scripts`
matches `/assets/scripts/a.lua` and `/assets/scripts/ui/b.lua`, but not
`/assets/scripts_backup/a.lua` or `/assets/script/a.lua`. `/` matches every
file. A missing leading slash and Windows separators (`\assets\scripts`) are
accepted.

## Notes and limits

- Output paths use `/` and always start with `/`, matching the ZIP entry names.
- Directory entries inside the APK are ignored.
- APKs with duplicate internal paths are rejected instead of silently keeping
  one of them.
- Corrupt, truncated or CRC-mismatched entries abort the run: a diff computed
  from partially readable data would be misleading.
- Only the ZIP compression methods stored and deflate are supported (what
  Android build tools produce). Encrypted archives are not supported.
- No parallelism yet; files are hashed one after another.

## Tests

```powershell
cargo test
```

Unit tests cover filters, diffing and ZIP indexing (including duplicate and
corrupt entries); integration tests in `tests/cli.rs` build temporary APK-like
ZIP files and check the executable's stdout, stderr and exit codes.
