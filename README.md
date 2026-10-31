# kpmerge — interactive KeePass 2 database merge

Merges two copies of the same `.kdbx` database that went out of sync (e.g. computer and phone).
The only dependency is `pykeepass`.

```bash
conda activate nnunetv2      # pip install pykeepass   (pexpect + pytest for the tests)
python kpmerge.py computer.kdbx phone.kdbx --label-a computer --label-b phone [-o merged.kdbx]
```

Options: `--keyfile-a/--keyfile-b` for key files, `--no-color`. Passwords are asked via a
hidden prompt (`getpass`): they are not echoed and do not end up in the shell history.

**Nothing stays in the terminal.** The whole session runs on the terminal's alternate screen
(like `less`/`vim`), so nothing it shows enters the scrollback. The screen is wiped on exit,
including after Ctrl-C, errors and SIGTERM/SIGHUP. Items taller than the terminal are paged.
Afterwards only one line remains: the output path and counts, with no titles, usernames or
passwords. The tool refuses to run when its input or output is redirected. It cannot protect
against tools that record the raw terminal stream, such as `script`, tmux `pipe-pane`, terminal
session logging, or running it through an assistant/IDE shell that captures output.

## How it works

A and B below mean the first and second file. In the UI, both are always called by their labels
(`--label-a`/`--label-b`, default: the file names), e.g. "keep computer's version" or "take
phone's version". The summary before writing and the final message show the entry counts of both
inputs and of the merged database.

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
  histories of both sides are merged.
* At the end you get a summary of all decisions (`e N` revisits item N). Then you pick the
  credentials for the output (A's, B's or a new password) and the file is written. The default
  output is `<A>_merged.kdbx`. The inputs are never modified unless you explicitly choose one as
  the output, in which case a `.bak` copy is made first. The output is then re-opened to verify it.
* The merged file stays about as large as the larger input. Versions with the same modification
  time count as the same version, as in KeePass's own sync. History is trimmed to the database's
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
* `python kpmerge.py --stats FILE [FILE]` prints a size breakdown: entries, history, attachments,
  icons. It shows only aggregate numbers, no content.
* A is the base: file format (KDBX 3.1 or 4), encryption settings and database metadata come from A.

Afterwards, copy the merged file to both devices so they share the same state again.

## Tests

```bash
python tests/make_test_dbs.py testdata   # A.kdbx (pw passA), B.kdbx (pw passB) with many conflict types
python -m pytest -q tests
```

The tests cover every conflict type, the applied results (including history preservation and
attachments), the full CLI driven through a pseudo-terminal, and that `keepassxc-cli` can read the
merged output, including for KDBX 3.1 databases created by KeePassXC.
