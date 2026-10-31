"""The merged file must not grow to ~size(A)+size(B) when both are copies of the same database."""
import base64
import os
import shutil
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass, create_database

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import kpmerge  # noqa: E402

T0 = datetime(2025, 1, 1, tzinfo=timezone.utc)


def build_base(path, n_entries=40, n_hist=8, n_icons=20):
    kp = create_database(str(path), password="pw")
    rnd = __import__("random").Random(1)
    meta = kp.tree.getroot().find("Meta")
    icons = meta.find("CustomIcons")
    if icons is None:
        icons = etree.SubElement(meta, "CustomIcons")
    icon_uuids = []
    for _ in range(n_icons):
        ic = etree.SubElement(icons, "Icon")
        u = base64.b64encode(uuid.uuid4().bytes).decode()
        etree.SubElement(ic, "UUID").text = u
        etree.SubElement(ic, "Data").text = base64.b64encode(rnd.randbytes(3000)).decode()
        icon_uuids.append(u)
    g = kp.add_group(kp.root_group, "Stuff")
    for i in range(n_entries):
        e = kp.add_entry(g, f"site{i}", f"user{i}", f"pw{i}-0", url=f"https://site{i}.example")
        e.add_attachment(kp.add_binary(rnd.randbytes(30_000)), f"doc{i}.bin")
        etree.SubElement(e._element, "CustomIconUUID").text = icon_uuids[i % n_icons]
        e.mtime = T0
        for v in range(1, n_hist + 1):
            e.save_history()
            e.password = f"pw{i}-{v}"
            e.mtime = T0 + timedelta(days=v)
    kp.save()


def phone_quirks(kp):
    """What another app may do on save: write empty standard fields, re-create favicons under new UUIDs."""
    root = kp.tree.getroot()
    for e in root.find("Root").iter("Entry"):
        keys = {s.findtext("Key") for s in e.findall("String")}
        for k in ("Notes", "URL", "UserName"):
            if k not in keys:
                s = etree.SubElement(e, "String")
                etree.SubElement(s, "Key").text = k
                etree.SubElement(s, "Value")
    remap = {}
    for ic in root.findall("Meta/CustomIcons/Icon"):
        new = base64.b64encode(uuid.uuid4().bytes).decode()
        remap[ic.findtext("UUID")] = new
        ic.find("UUID").text = new
    for c in root.find("Root").iter("CustomIconUUID"):
        c.text = remap.get(c.text, c.text)


def test_merged_size_does_not_add_up(tmp_path):
    base, a, b, out = (tmp_path / n for n in ("base.kdbx", "A.kdbx", "B.kdbx", "M.kdbx"))
    build_base(base)
    shutil.copy(base, a)
    shutil.copy(base, b)
    t = T0 + timedelta(days=100)
    kp = PyKeePass(str(a), password="pw")      # A: edit 5 entries
    for e in kp.find_entries(title="site[0-4]$", regex=True):
        e.save_history()
        e.notes = "edited on computer"
        e.mtime = t
    kp.save()
    kp = PyKeePass(str(b), password="pw")      # B: edit 5 other entries + quirks
    for e in kp.find_entries(title="site[5-9]$", regex=True):
        e.save_history()
        e.url = "https://changed.example"
        e.mtime = t + timedelta(days=1)
    phone_quirks(kp)
    kp.save()

    A = kpmerge.Db(PyKeePass(str(a), password="pw"), "A", a)
    B = kpmerge.Db(PyKeePass(str(b), password="pw"), "B", b)
    m = kpmerge.Merger(A, B)
    m.plan()
    assert len(m.items) == 10                   # only the 10 real edits need a decision
    for it in m.items:
        it.decision = it.suggestion
    m.apply()
    kpmerge.save_db(A.kp, out)

    size_a, size_b, size_m = (os.path.getsize(p) for p in (a, b, out))
    assert size_m < 1.1 * max(size_a, size_b), (size_a, size_b, size_m)
    kp = PyKeePass(str(out), password="pw")
    root = kp.tree.getroot()
    assert len(root.findall("Meta/CustomIcons/Icon")) == 20
    assert len(kp.binaries) == 40
    for e in kp.entries:
        if not e.is_a_history_entry:
            assert len(e.history) <= 10
            assert e.attachments[0].data and len(e.attachments[0].data) == 30_000
    assert kp.find_entries(title="site3", first=True).notes == "edited on computer"
    assert kp.find_entries(title="site7", first=True).url == "https://changed.example"


def test_slim_bitwarden_copy(tmp_path):
    src, dst = tmp_path / "full.kdbx", tmp_path / "bw.kdbx"
    build_base(src)
    kp = PyKeePass(str(src), password="pw")
    kp.trash_entry(kp.find_entries(title="site0", first=True))
    kp.save()
    full = PyKeePass(str(src), password="pw")
    st = kpmerge.make_slim_copy(src, dst, "pw", None, drop_attachments=True)
    assert st["entries"] == 39 and st["recycled"] == 1 and st["icons"] == 20
    assert st["history"] == 40 * 8 and st["attachments"] == 39
    assert os.path.getsize(dst) < 0.2 * os.path.getsize(src)
    bw = PyKeePass(str(dst), password="pw")
    assert kpmerge.strict_problems(bw) == []
    live = [e for e in bw.entries if not e.is_a_history_entry]
    assert len(live) == 39 and not any(e.history for e in live) and not any(e.attachments for e in live)
    assert len(bw.binaries) == 0 and not bw.tree.getroot().findall("Meta/CustomIcons/Icon")
    assert bw.find_entries(title="site5", first=True).password == "pw5-8"     # fields intact
    assert full.find_entries(title="site5", first=True).history                 # source untouched
    # keeping attachments
    st = kpmerge.make_slim_copy(src, dst, "pw", None, drop_attachments=False)
    bw = PyKeePass(str(dst), password="pw")
    assert bw.find_entries(title="site5", first=True).attachments[0].data.__len__() == 30_000
    assert len(bw.binaries) == 39
    if shutil.which("keepassxc-cli"):
        import subprocess
        r = subprocess.run(["keepassxc-cli", "ls", "-R", str(dst)], input=b"pw\n", capture_output=True)
        assert r.returncode == 0 and b"site5" in r.stdout, r.stderr
