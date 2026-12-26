# kpmerge

Interactively merge two copies of the same KeePass 2 database (`.kdbx`) that went out of sync, for
example the one on your computer and the one on your phone.

- **You decide:** every difference is shown with both values, timestamps and a suggestion.
- **Three-way comparison:** the entry histories show which side really changed a field.
- **Nothing is lost:** the version you do not take goes into the entry's history.
- **Safe:** the input files are not modified, everything runs offline, and nothing it shows stays in the
  terminal scrollback.
- **Compatible:** reads and writes KDBX 3.1 and 4 (KeePass 2, KeePassXC, and other apps using the
  format), and can save a slimmed copy for importing into Bitwarden.

```text
 [5/15] Entry differs between computer and phone
  Entry: Amazon   in computer: Internet   in phone: Internet

                      computer                    phone
  Last modified       2026-03-01 13:00:00 CET     2026-04-02 20:30:00 CEST  ◀ newer

  ● URL   → suggest computer: only computer changed it since the common version
      common:   https://amazon.de
      computer: https://www.amazon.de/login
      phone:    https://amazon.de
  ● Notes   → suggest phone: only phone changed it since the common version
      common:   Prime member
      computer: Prime member
      phone:    Prime member
                Prime cancelled 2026-04

  Suggestion: merge: take each field as suggested — the fields favour different sides
  [a] keep computer's version  [b] take phone's version  [m] merge  [f] pick field by field  [k] keep both
```

(Made-up test data, shortened.)

## Installation

Requires Python 3.10 or newer on Linux or macOS. It is developed and tested on Linux. Windows is untested;
use WSL there.

```bash
pipx install git+https://github.com/Karol-G/kpmerge
```

`uv tool install git+https://github.com/Karol-G/kpmerge` works as well, and so does plain `pip install`
in a virtual environment.

## Usage

```bash
kpmerge computer.kdbx phone.kdbx --label-a computer --label-b phone -o merged.kdbx
```

1. Enter the passwords of both databases. They are not echoed and do not end up in the shell history.
2. Go through the differences. Enter takes the suggestion.
3. Check the summary, choose the password and file name of the merged database, and save.
4. Copy the merged file to all devices, so that they share the same state again.

| Key | Action |
| --- | --- |
| Enter | take the suggestion |
| `a` / `b` | take the first / second file's version |
| `m` / `f` | merge the fields as suggested / pick them one by one |
| `k` | keep both, or keep the item |
| `d` / `i` / `s` | delete, add (import) or skip an item that exists on one side only |
| `r` | reveal or hide passwords and protected fields |
| `u` | go back |
| `!` | accept all remaining suggestions |
| `q` | quit without saving |

| Option | Meaning |
| --- | --- |
| `-o`, `--output FILE` | merged file (default: `<A>_merged.kdbx`) |
| `--label-a`, `--label-b NAME` | names shown for the two files (default: file names) |
| `--keyfile-a`, `--keyfile-b FILE` | key files |
| `--stats` | only print a size breakdown of the given file(s) |
| `--no-color` | plain output |

Both files must be copies of the **same** database. Unrelated databases have no entries in common, so
everything in the second one would simply be offered as new.

## Privacy

The whole session runs on the terminal's alternate screen (like `less` or `vim`), so nothing it shows
enters the scrollback. The screen is wiped on exit, including after Ctrl-C, errors and SIGTERM/SIGHUP.
Afterwards only the output paths and entry counts remain, with no titles, usernames or passwords. The
tool refuses to merge when its input or output is redirected. It cannot protect against tools that record
the raw terminal stream, such as `script`, tmux `pipe-pane` or terminal session logging.

## How it works

A and B below mean the first and second file. The tool itself always shows their labels.

* Entries and groups are matched by their KeePass UUID (identical in both copies).
* Every difference is shown one by one, with the differing fields, the creation, modification
  and location-change times of both sides, and a suggestion. Press Enter to take the suggestion.
  * **Entry differs:** `a` keep A / `b` take B / `m` merge per field as suggested / `f` pick field
    by field / `k` keep both (B is added as `Title [label-B]`).
  * **Only in A / only in B:** keep/delete or add/skip. If the other side recorded a deletion
    (KeePass `DeletedObjects`), the suggestion follows whichever happened last: the deletion or the
    last modification.
  * **Possible duplicate:** entries created separately on both sides with the same title and
    username. You can keep both, only A's, or only B's.
  * **Groups:** renamed or moved groups, and groups that exist on one side only.
  * `r` reveals or hides passwords and protected fields, `u` goes back, `!` accepts all remaining
    suggestions, `q` aborts.
* **Suggestions** use a three-way comparison. The newest entry version present in *both*
  histories is taken as the common ancestor. A field changed on one side only comes from that
  side. A field changed on both sides comes from the side modified more recently. A move (for
  example to the recycle bin) follows the side with the newer location-change time.
* **Nothing is lost:** the entry version that is not taken goes into the entry's history, and the
  histories of both sides are merged. Only the database's own history limits still apply (see below).
* At the end you get a summary of all decisions (`e N` revisits item N). Then you pick the
  credentials for the output (A's, B's or a new password) and the file is written. The default
  output is `<A>_merged.kdbx`. The inputs are never modified unless you explicitly choose one as
  the output, in which case a backup copy (`.bak`, `.bak2`, ...) is made first. The output is then
  re-opened to verify it.
* The merged file stays about as large as the larger input. Versions with the same modification
  time count as the same version, as in KeePass's own sync (a current version you decide against is
  kept anyway if its content differs). History is trimmed to the database's
  limits (`HistoryMaxItems`/`HistoryMaxSize`, default 10 versions / 6 MB per entry). Identical
  custom icons are reused, and attachment data that nothing references is dropped.
* After saving, you can also save a **slimmed copy for importing into Bitwarden**
  (`<output>_bitwarden.kdbx`, same password). It keeps all entries with their fields, but drops
  entry history, custom icons, the recycle bin and its entries, deletion records and, if you
  choose, attachments. The merged database itself stays complete.
* Files are written in the strict form that Bitwarden's "KeePass (kdbx)" import requires. That
  importer uses the Rust `keepass` crate and has a 10 MiB limit. In KDBX 3.1, every timestamp is
  exactly `YYYY-MM-DDTHH:MM:SSZ`; pykeepass's own `+00:00`/microsecond times would make Bitwarden
  reject the file as "not formatted correctly". After saving, each file is checked against the
  same rules (dates, flags, IDs) and the size limit.
* `kpmerge --stats FILE [FILE]` prints a size breakdown: entries, history, attachments,
  icons. It shows only aggregate numbers, no content.
* A is the base: file format (KDBX 3.1 or 4), encryption settings and database metadata come from A.

Afterwards, copy the merged file to both devices so they share the same state again.

## Development

```bash
git clone https://github.com/Karol-G/kpmerge && cd kpmerge
pip install -e '.[dev]'
pytest -n auto
ruff check .
python tests/make_test_dbs.py testdata   # sample databases to try it: A.kdbx (passA), B.kdbx (passB)
```

The tests cover every conflict type, the full program driven through a pseudo-terminal, and that
`keepassxc-cli` can read the results (skipped if it is not installed).

## License

[MIT](LICENSE)
