import io
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from pykeepass import PyKeePass

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import kpmerge  # noqa: E402
import make_test_dbs as mk  # noqa: E402


@pytest.fixture(scope="session")
def db_templates(tmp_path_factory):
    d = tmp_path_factory.mktemp("templates")
    mk.main(d)
    return d


@pytest.fixture()
def dbs(db_templates, tmp_path):
    for f in db_templates.glob("*.kdbx"):   # creating them is slow (key derivation), copying is not
        shutil.copy(f, tmp_path)
    return tmp_path


def load(d, decisions=None):
    A = kpmerge.Db(PyKeePass(str(d / "A.kdbx"), password="passA"), "computer", d / "A.kdbx")
    B = kpmerge.Db(PyKeePass(str(d / "B.kdbx"), password="passB"), "phone", d / "B.kdbx")
    m = kpmerge.Merger(A, B)
    m.plan()
    for it in m.items:
        db, el = (A, it.a) if it.a is not None else (B, it.b)
        it.decision = (decisions or {}).get(db.title(el), it.suggestion)
    return m


def merge(d, decisions=None, field_choices=None):
    m = load(d, decisions)
    for it in m.items:
        title = m.A.title(it.a) if it.a is not None else m.B.title(it.b)
        if field_choices and title in field_choices:
            it.decision = "f"
            it.field_choices = field_choices[title]
    projected = m.projected_entries()
    m.apply()
    out = d / "merged.kdbx"
    kpmerge.save_db(m.A.kp, out)
    kp = PyKeePass(str(out), password="passA")
    assert projected == len([e for e in kp.entries if not e.is_a_history_entry])  # summary count is exact
    assert kpmerge.strict_problems(kp) == []                                         # Bitwarden-safe
    return kp, m


def find(kp, title, **kw):
    res = [e for e in kp.find_entries(title=title, **kw) if not e.is_a_history_entry]
    return res


def one(kp, title):
    res = find(kp, title)
    assert len(res) == 1, (title, res)
    return res[0]


def test_plan_suggestions(dbs):
    m = load(dbs)
    got = {}
    for it in m.items:
        title = m.A.title(it.a) if it.a is not None else m.B.title(it.b)
        got[title] = (it.kind, it.suggestion)
    assert got == {
        "Mail": ("group_both", "a"),
        "Travel": ("group_only_b", "i"),
        "Recycle Bin": ("group_only_a", "k"),
        "Bank": ("entry_both", "b"),           # changed on both, B newer
        "Amazon": ("entry_both", "m"),         # URL only in A, notes only in B
        "GitHub": ("entry_both", "b"),         # only B changed
        "Netflix": ("entry_dup", "k"),         # created separately, different passwords
        "Old Forum": ("entry_only_a", "d"),    # deleted in B
        "Gym": ("entry_only_b", "i"),          # deleted in A, but modified in B afterwards
        "New Laptop PIN": ("entry_only_a", "k"),
        "Router": ("entry_both", "b"),         # no common history, B newer
        "Server": ("entry_both", "b"),
        "VPN": ("entry_both", "a"),
        "Shop": ("entry_both", "a"),           # moved to recycle bin in A
        "Airline": ("entry_only_b", "i"),
    }
    assert m.auto_identical == 3
    amazon = next(it for it in m.items if it.a is not None and m.A.title(it.a) == "Amazon")
    assert amazon.field_choices == {"str:URL": "a", "str:Notes": "b"}


def test_apply_suggestions(dbs):
    kp, m = merge(dbs)
    assert one(kp, "GitHub").password == "gh-B-new"
    amazon = one(kp, "Amazon")
    assert amazon.url == "https://www.amazon.de/login"
    assert amazon.notes == "Prime member\nPrime cancelled 2026-04"
    # both previous versions are kept in history
    hist_notes = {(h.url, h.notes) for h in amazon.history}
    assert ("https://www.amazon.de/login", "Prime member") in hist_notes
    assert ("https://amazon.de", "Prime member\nPrime cancelled 2026-04") in hist_notes
    bank = one(kp, "Bank")
    assert bank.password == "bank-B-newest"
    assert "bank-A-new" in {h.password for h in bank.history}
    assert "bank-old" in {h.password for h in bank.history}
    assert find(kp, "Old Forum") == []
    assert one(kp, "Shop").group.name == "Recycle Bin"
    assert one(kp, "New Laptop PIN").password == "1234"
    assert one(kp, "Airline").group.name == "Travel"
    assert sorted(e.password for e in find(kp, "Netflix")) == ["nfx-A", "nfx-B"]
    assert kp.find_groups(name="Mail", first=True) is not None
    assert kp.find_groups(name="Email", first=True) is None
    vpn = one(kp, "VPN")
    assert vpn.get_custom_property("OTP seed") == "JBSWY3DPEHPK3PXP"
    assert vpn.is_custom_property_protected("OTP seed")
    assert one(kp, "Gym").notes == "locker 12, renewed"
    srv = one(kp, "Server")
    assert [a.filename for a in srv.attachments] == ["server.key"]
    assert srv.attachments[0].data == mk.ATTACHMENT
    assert one(kp, "Router").password == "router-B"
    assert "router-A" in {h.password for h in one(kp, "Router").history}
    # calendar: identical content, histories merged (B's intermediate "temp" version kept)
    assert "temp" in {h.notes for h in one(kp, "Calendar").history}
    # deletion records: Old Forum recorded, Gym (re-added) not
    deleted = {kpmerge.uid(d) for d in kp.tree.getroot().findall("Root/DeletedObjects/DeletedObject")}
    old_forum_uuid = PyKeePass(str(dbs / "base.kdbx"), password="base").find_entries(title="Old Forum", first=True).uuid
    assert old_forum_uuid.bytes in deleted
    assert one(kp, "Gym").uuid.bytes not in deleted
    # all uuids unique
    uuids = [e.uuid for e in kp.entries if not e.is_a_history_entry]
    assert len(uuids) == len(set(uuids)) == 15


def test_overrides(dbs):
    kp, m = merge(dbs, decisions={"GitHub": "a", "Old Forum": "k", "Airline": "s", "Travel": "s",
                                  "Netflix": "b", "Mail": "b", "Shop": "b", "Router": "k"})
    gh = one(kp, "GitHub")
    assert gh.password == "gh-old-pass"
    assert "gh-B-new" in {h.password for h in gh.history}   # B's version preserved in history
    assert one(kp, "Old Forum").password == "forum123"
    assert find(kp, "Airline") == []
    assert kp.find_groups(name="Travel", first=True) is None
    assert [e.password for e in find(kp, "Netflix")] == ["nfx-B"]
    assert kp.find_groups(name="Email", first=True) is not None
    assert one(kp, "Shop").group.name == "Internet"
    routers = sorted((e.title, e.password) for e in kp.entries
                     if not e.is_a_history_entry and e.title.startswith("Router"))
    assert routers == [("Router", "router-A"), ("Router [phone]", "router-B")]


def test_skipped_parent_group_falls_back(dbs):
    # group Travel skipped but entry Airline added -> lands in nearest existing ancestor (root)
    kp, m = merge(dbs, decisions={"Travel": "s"})
    assert one(kp, "Airline").group.is_root_group


def test_field_by_field(dbs):
    kp, m = merge(dbs, field_choices={"Router": {"str:Password": "a", "str:URL": "b"},
                                      "Server": {"str:Notes": "a", "Attachments": "b"}})
    r = one(kp, "Router")
    assert (r.password, r.url) == ("router-A", "http://192.168.1.1")
    srv = one(kp, "Server")
    assert srv.notes == "line 1\nline 2\nline 3"
    assert srv.attachments[0].data == mk.ATTACHMENT


def test_inputs_untouched(dbs):
    before = {p: p.read_bytes() for p in (dbs / "A.kdbx", dbs / "B.kdbx")}
    merge(dbs)
    assert before == {p: p.read_bytes() for p in before}


@pytest.mark.skipif(shutil.which("keepassxc-cli") is None, reason="keepassxc-cli not installed")
def test_keepassxc_reads_output(dbs):
    merge(dbs)
    out = dbs / "merged.kdbx"
    r = subprocess.run(["keepassxc-cli", "ls", "-R", "-f", str(out)], input="passA\n",
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    for title in ["Airline", "Gym", "Netflix", "New Laptop PIN", "Server"]:
        assert title in r.stdout
    r = subprocess.run(["keepassxc-cli", "show", "-s", "-a", "Password", str(out), "Banking/Bank"],
                       input="passA\n", capture_output=True, text=True)
    assert r.stdout.strip().splitlines()[-1] == "bank-B-newest", r.stdout + r.stderr
    r = subprocess.run(["keepassxc-cli", "attachment-export", "--stdout", str(out), "Misc/Server", "server.key"],
                       input=b"passA\n", capture_output=True)
    assert mk.ATTACHMENT in r.stdout, r.stderr


def test_cli_end_to_end(dbs):
    pexpect = pytest.importorskip("pexpect")
    out = dbs / "cli_out.kdbx"
    c = pexpect.spawn(sys.executable, [str(ROOT / "kpmerge.py"), str(dbs / "A.kdbx"), str(dbs / "B.kdbx"),
                                       "-o", str(out), "--no-color", "--label-a", "laptop", "--label-b", "mobile"],
                      encoding="utf-8", timeout=30, dimensions=(200, 160))
    log = io.StringIO()
    c.logfile_read = log
    c.expect("Password for laptop")
    c.sendline("wrong")
    c.expect("Wrong password")
    c.expect("Password for laptop")
    c.sendline("passA")
    c.expect("Password for mobile")
    c.sendline("passB")
    c.expect("Press Enter")
    c.sendline("")
    c.expect(r"\[1/15\] Group differs between laptop and mobile")
    c.expect("keep laptop's version")
    c.expect(r"Choice \[a\]: ")
    c.sendline("b")                       # group: take B's name "Email"
    c.expect(r"\[2/15\]")
    c.expect(r"Choice \[i\]: ")
    c.sendline("u")                       # go back
    c.expect(r"\[1/15\]")
    c.expect(r"Choice \[b\]: ")           # previous decision is remembered
    c.sendline("")
    c.expect(r"Choice \[i\]: ")
    c.sendline("!")
    c.expect(r"\[y/N\]: ")
    c.sendline("y")
    c.expect("Summary of the merge")
    c.expect(r"Entries: laptop: 13   mobile: 13   merged: 15 \(expected\)")
    c.expect("Choice: ")
    c.sendline("e 4")                     # revisit Bank
    c.expect(r"Choice \[b\]: ")
    c.sendline("r")                       # reveal passwords
    c.expect("bank-B-newest")
    c.expect(r"Choice \[b\]: ")
    c.sendline("a")
    c.expect("Choice: ")
    c.sendline("w")
    c.expect(r"Choice \[a\]: ")
    c.sendline("n")
    c.expect("New password: ")
    c.sendline("newpw")
    c.expect("Repeat new password: ")
    c.sendline("newpw")
    c.expect("Output file")
    c.sendline("")
    c.expect("verified")
    c.expect(r"Entries: laptop: 13   mobile: 13   merged: 15")
    c.expect(r"Save a slimmed Bitwarden copy too\? \[y/N\]: ")
    c.sendline("y")
    c.expect("Bitwarden copy file")
    c.sendline("")
    c.expect(r"Remove attachments from the Bitwarden copy .*\[Y/n\]: ")
    c.sendline("")
    c.expect("Saved Bitwarden copy")
    c.expect("Press Enter to exit")
    c.sendline("")
    c.expect(pexpect.EOF)
    assert_nothing_leaks(log.getvalue())
    assert "Merged database written to" in log.getvalue().rsplit(kpmerge.Screen.LEAVE, 1)[1]
    assert "Bitwarden copy written to" in log.getvalue().rsplit(kpmerge.Screen.LEAVE, 1)[1]
    bw = PyKeePass(str(out.with_name("cli_out_bitwarden.kdbx")), password="newpw")
    live = [e for e in bw.entries if not e.is_a_history_entry]
    assert len(live) == 14                      # Shop sits in the recycle bin -> not exported
    assert not any(e.history or e.attachments for e in live)
    kp = PyKeePass(str(out), password="newpw")
    assert kp.find_groups(name="Email", first=True) is not None
    assert one(kp, "Bank").password == "bank-A-new"
    assert one(kp, "GitHub").password == "gh-B-new"


def test_cli_quit_writes_nothing(dbs):
    pexpect = pytest.importorskip("pexpect")
    out = dbs / "never.kdbx"
    c = pexpect.spawn(sys.executable, [str(ROOT / "kpmerge.py"), str(dbs / "A.kdbx"), str(dbs / "B.kdbx"),
                                       "-o", str(out), "--no-color"], encoding="utf-8", timeout=30, dimensions=(200, 160))
    log = io.StringIO()
    c.logfile_read = log
    c.expect("Password for A")
    c.sendline("passA")
    c.expect("Password for B")
    c.sendline("passB")
    c.expect("Press Enter")
    c.sendline("")
    c.expect(r"Choice \[a\]: ")
    c.sendline("q")
    c.expect(r"\[y/N\]: ")
    c.sendline("y")
    c.expect("Nothing was written")
    c.expect(pexpect.EOF)
    assert not out.exists()
    assert_nothing_leaks(log.getvalue())


def test_cli_ctrl_c_restores_screen(dbs):
    pexpect = pytest.importorskip("pexpect")
    c = pexpect.spawn(sys.executable, [str(ROOT / "kpmerge.py"), str(dbs / "A.kdbx"), str(dbs / "B.kdbx"),
                                       "--no-color"], encoding="utf-8", timeout=30, dimensions=(200, 160))
    log = io.StringIO()
    c.logfile_read = log
    c.expect("Password for A")
    c.sendline("passA")
    c.expect("Password for B")
    c.sendline("passB")
    c.expect("Press Enter")
    c.sendline("")
    c.expect(r"Choice \[a\]: ")
    c.sendline("r")                       # reveal secrets, then interrupt
    c.expect(r"Choice \[a\]: ")
    c.sendintr()
    c.expect(pexpect.EOF)
    assert_nothing_leaks(log.getvalue())


def test_cli_pages_long_items_on_small_terminal(dbs):
    pexpect = pytest.importorskip("pexpect")
    c = pexpect.spawn(sys.executable, [str(ROOT / "kpmerge.py"), str(dbs / "A.kdbx"), str(dbs / "B.kdbx"),
                                       "--no-color"], encoding="utf-8", timeout=30, dimensions=(15, 100))
    c.expect("Password for A")
    c.sendline("passA")
    c.expect("Password for B")
    c.sendline("passB")
    c.expect("Press Enter")
    c.sendline("")
    c.expect(r"page 1/\d+, Enter for more")
    c.sendline("")
    c.expect(r"Choice \[a\]: ")
    c.sendline("q")
    c.expect(r"\[y/N\]: ")
    c.sendline("y")
    c.expect("Nothing was written")
    c.expect(pexpect.EOF)


def test_cli_refuses_without_terminal(dbs):
    r = subprocess.run([sys.executable, str(ROOT / "kpmerge.py"), str(dbs / "A.kdbx"), str(dbs / "B.kdbx")],
                       input="passA\npassB\n", capture_output=True, text=True)
    assert r.returncode != 0
    assert "interactive terminal" in r.stderr


SENSITIVE = ["GitHub", "Amazon", "Netflix", "Bank", "gh-B-new", "bank-B-newest", "octo", "Prime"]


def assert_nothing_leaks(output: str):
    """All database content must be drawn on the private screen only, never before entering or after leaving it."""
    assert output.count(kpmerge.Screen.ENTER) == 1
    assert output.count(kpmerge.Screen.LEAVE) == 1
    before, rest = output.split(kpmerge.Screen.ENTER)
    inside, after = rest.split(kpmerge.Screen.LEAVE)
    assert "Bank" in inside or "Mail" in inside      # sanity: content was shown privately
    for word in SENSITIVE:
        assert word not in before and word not in after, word


def _xc(*args, stdin="pw\n"):
    return subprocess.run(["keepassxc-cli", *args], input=stdin.encode(), capture_output=True)


@pytest.mark.skipif(shutil.which("keepassxc-cli") is None, reason="keepassxc-cli not installed")
def test_keepassxc_created_kdbx3_databases(tmp_path):
    """Inputs written by KeePassXC (KDBX 3.1 with Meta/HeaderHash) must merge into a file KeePassXC reads."""
    import time
    base, a, b, out = (tmp_path / n for n in ("base.kdbx", "A.kdbx", "B.kdbx", "M.kdbx"))
    _xc("db-create", "-p", str(base), stdin="pw\npw\n")
    _xc("mkdir", str(base), "Web")
    for t in ("Alpha", "Beta", "Gamma"):
        _xc("add", "-u", f"user{t}", "-p", str(base), f"Web/{t}", stdin=f"pw\nsecret{t}\n")
    shutil.copy(base, a)
    shutil.copy(base, b)
    time.sleep(1.1)
    _xc("edit", "-p", str(a), "Web/Alpha", stdin="pw\nnewA\n")
    time.sleep(1.1)
    _xc("edit", "--url", "https://beta.example", str(b), "Web/Beta")
    _xc("rm", str(b), "Web/Gamma")  # moves to recycle bin
    payload = tmp_path / "note.txt"
    payload.write_bytes(b"attached!\n")
    _xc("attachment-import", str(b), "Web/Beta", "note.txt", str(payload))

    A = kpmerge.Db(PyKeePass(str(a), password="pw"), "A", a)
    B = kpmerge.Db(PyKeePass(str(b), password="pw"), "B", b)
    assert A.kp.version < (4, 0)
    m = kpmerge.Merger(A, B)
    m.plan()
    for it in m.items:
        it.decision = it.suggestion
    m.apply()
    kpmerge.save_db(A.kp, out)

    r = _xc("ls", "-R", str(out))
    assert r.returncode == 0, r.stderr
    # every timestamp must be exactly KeePass's KDBX3 form (Bitwarden's importer rejects anything else)
    merged = PyKeePass(str(out), password="pw")
    assert kpmerge.strict_problems(merged) == []
    times = [el.text for el in merged.tree.getroot().iter()
             if isinstance(el.tag, str) and el.tag in kpmerge.TIME_ELEMENT_TAGS and el.text]
    assert times and all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t) for t in times), \
        sorted({re.sub(r"\d", "9", t) for t in times})
    assert b"Recycle Bin/\n  Gamma" in r.stdout
    assert b"Password: newA" in _xc("show", "-s", str(out), "Web/Alpha").stdout
    assert b"https://beta.example" in _xc("show", str(out), "Web/Beta").stdout
    assert _xc("attachment-export", "--stdout", str(out), "Web/Beta", "note.txt").stdout.endswith(b"attached!\n")


@pytest.mark.skipif(shutil.which("keepassxc-cli") is None, reason="keepassxc-cli not installed")
def test_strict_check_flags_pykeepass_style_times(tmp_path):
    """Regression: pykeepass writes KDBX3 times as '...+00:00' (with microseconds); Bitwarden rejects that."""
    from datetime import datetime, timezone
    src = tmp_path / "x.kdbx"
    _xc("db-create", "-p", str(src), stdin="pw\npw\n")
    _xc("add", "-u", "u", "-p", str(src), "E", stdin="pw\nsecret\n")
    kp = PyKeePass(str(src), password="pw")
    assert kp.version < (4, 0)
    e = kp.find_entries(title="E", first=True)
    e.mtime = datetime.now(timezone.utc)                  # pykeepass: isoformat with +00:00 / microseconds
    assert "+00:00" in e._element.findtext("Times/LastModificationTime")
    assert kpmerge.strict_problems(kp)
    kpmerge.save_db(kp, tmp_path / "y.kdbx")
    kp2 = PyKeePass(str(tmp_path / "y.kdbx"), password="pw")
    assert kpmerge.strict_problems(kp2) == []
    assert kp2.find_entries(title="E", first=True).mtime.replace(microsecond=0) == e.mtime.replace(microsecond=0)


@pytest.mark.parametrize("decision", ["a", "b"])
def test_same_second_edits_keep_the_other_version(dbs, decision):
    """Both sides changed an entry in the same second: the version not taken must still go to the history."""
    for name, pw in (("A", "passA"), ("B", "passB")):
        kp = PyKeePass(str(dbs / f"{name}.kdbx"), password=pw)
        mk.edit(one(kp, "Bank"), mk.T4, password=f"same-second-{name}")
        kp.save()
    kp, _ = merge(dbs, decisions={"Bank": decision})
    bank = one(kp, "Bank")
    taken, other = ("A", "B") if decision == "a" else ("B", "A")
    assert bank.password == f"same-second-{taken}"
    assert [h.password for h in bank.history].count(f"same-second-{other}") == 1


@pytest.mark.skipif(shutil.which("keepassxc-cli") is None, reason="keepassxc-cli not installed")
@pytest.mark.parametrize("base_is_v3", [True, False])
def test_mixed_formats(dbs, base_is_v3):
    """KDBX 3.1 and KDBX 4 inputs can be combined; the result has the format of the first file."""
    old = dbs / "old.kdbx"
    _xc("db-create", "-p", str(old), stdin="pw\npw\n")
    _xc("add", "-u", "u", "-p", str(old), "Legacy", stdin="pw\nlegacy-pw\n")
    v3 = kpmerge.Db(PyKeePass(str(old), password="pw"), "old", old)
    v4 = kpmerge.Db(PyKeePass(str(dbs / "B.kdbx"), password="passB"), "new", dbs / "B.kdbx")
    assert v3.kp.version < (4, 0) <= v4.kp.version
    first, second = (v3, v4) if base_is_v3 else (v4, v3)
    m = kpmerge.Merger(first, second)
    for it in m.plan():
        it.decision = it.suggestion
    m.apply()
    out, pw = dbs / "mixed.kdbx", "pw" if base_is_v3 else "passB"
    kpmerge.save_db(first.kp, out)
    kp = PyKeePass(str(out), password=pw)
    assert (kp.version < (4, 0)) == base_is_v3
    assert kpmerge.strict_problems(kp) == []
    assert one(kp, "Legacy").password == "legacy-pw"
    assert one(kp, "Server").attachments[0].data == mk.ATTACHMENT
    r = _xc("show", "-s", str(out), "Banking/Bank", stdin=pw + "\n")
    assert b"bank-B-newest" in r.stdout, r.stderr


def _to_output_prompt(dbs, *args):
    pexpect = pytest.importorskip("pexpect")
    c = pexpect.spawn(sys.executable, [str(ROOT / "kpmerge.py"), str(dbs / "A.kdbx"), str(dbs / "B.kdbx"),
                                       "--no-color", *args], encoding="utf-8", timeout=60, dimensions=(200, 160))
    for expect, send in [("Password for A", "passA"), ("Password for B", "passB"), ("Press Enter", ""),
                         (r"Choice \[a\]: ", "!"), (r"\[y/N\]: ", "y"), ("Summary of the merge", None),
                         ("Choice: ", "w"), (r"Choice \[a\]: ", "a"), ("Output file", None)]:
        c.expect(expect)
        if send is not None:
            c.sendline(send)
    return c, pexpect


def test_cli_unusable_output_asks_again_and_interrupt_after_saving(dbs):
    taken, good = dbs / "taken.kdbx", dbs / "good.kdbx"
    taken.write_bytes(b"precious")
    c, pexpect = _to_output_prompt(dbs)
    c.sendline(str(dbs / "missing" / "x.kdbx"))
    c.expect("does not exist")
    c.expect("Output file")
    c.sendline(str(taken))
    c.expect(r"Overwrite\? \[y/N\]: ")
    c.sendline("n")
    c.expect("Output file")
    c.sendline(str(good))
    c.expect("Save a slimmed Bitwarden copy")
    c.sendintr()                          # the merged file exists already, and the message must say so
    c.expect("Merged database written to")
    c.expect(pexpect.EOF)
    assert taken.read_bytes() == b"precious"
    assert one(PyKeePass(str(good), password="passA"), "GitHub").password == "gh-B-new"


def test_cli_overwriting_an_input_keeps_every_backup(dbs):
    a = dbs / "A.kdbx"
    original, older = a.read_bytes(), dbs / "A.kdbx.bak"
    older.write_bytes(b"older backup")
    c, pexpect = _to_output_prompt(dbs, "-o", str(a))
    c.sendline("")
    c.expect("Type 'yes': ")
    c.sendline("yes")
    c.expect("Save a slimmed Bitwarden copy")
    c.sendline("n")
    c.expect("Press Enter to exit")
    c.sendline("")
    c.expect(r"backed up to .*A\.kdbx\.bak2")
    c.expect(pexpect.EOF)
    assert older.read_bytes() == b"older backup"
    assert (dbs / "A.kdbx.bak2").read_bytes() == original
    assert a.read_bytes() != original
