#!/usr/bin/env python3
"""Create a pair of out-of-sync test databases (A = "computer", B = "phone") from a common base.

    python tests/make_test_dbs.py OUT_DIR

Writes OUT_DIR/base.kdbx (password "base"), OUT_DIR/A.kdbx (password "passA") and
OUT_DIR/B.kdbx (password "passB").
"""
import base64
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass, create_database

T0 = datetime(2026, 1, 10, 9, 0, tzinfo=timezone.utc)   # base
T1 = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)   # first edits on A
T2 = datetime(2026, 4, 2, 18, 30, tzinfo=timezone.utc)  # first edits on B
T3 = datetime(2026, 5, 5, 8, 15, tzinfo=timezone.utc)   # later edits on B
T4 = datetime(2026, 6, 6, 20, 45, tzinfo=timezone.utc)  # later edits on A

PW = {"base": "base", "A": "passA", "B": "passB"}
ATTACHMENT = b"-----BEGIN KEY-----\nserver-key-data\n-----END KEY-----\n"


def stamp(el, t, created=None):
    el.mtime = t
    el.atime = t
    if created:
        el.ctime = created
        el._set_times_property("LocationChanged", created)


def edit(entry, t, **changes):
    entry.save_history()
    for k, v in changes.items():
        setattr(entry, k, v)
    stamp(entry, t)


def entry(kp, path, title):
    return kp.find_entries(title=title, first=True, recursive=True,
                           group=kp.find_groups(path=path) if path else None)


def make_base(path):
    kp = create_database(str(path), password=PW["base"])
    root = kp.root_group
    groups = {}
    for name in ["Internet", "Email", "Banking", "Misc"]:
        groups[name] = kp.add_group(root, name)
        stamp(groups[name], T0, T0)
    data = [
        ("Internet", "Wikipedia", "wikiuser", "wikipw", "https://wikipedia.org", ""),
        ("Internet", "GitHub", "octo", "gh-old-pass", "https://github.com", "2FA enabled"),
        ("Internet", "Amazon", "shopper", "amz-pass", "https://amazon.de", "Prime member"),
        ("Internet", "Old Forum", "forumguy", "forum123", "https://forum.example", ""),
        ("Internet", "Shop", "buyer", "shop-pw", "https://shop.example", ""),
        ("Internet", "Calendar", "cal", "cal-pw", "https://cal.example", "shared calendar"),
        ("Banking", "Bank", "acct-42", "bank-old", "https://bank.example", "PIN letter in drawer"),
        ("Email", "Gmail", "me@gmail.com", "mail-pw", "https://mail.google.com", ""),
        ("Misc", "VPN", "vpnuser", "vpn-pw", "vpn.example", ""),
        ("Misc", "Server", "root", "srv-pw", "ssh://server.example", "line 1\nline 2\nline 3"),
        ("Misc", "Gym", "member77", "gym-pw", "", "locker 12"),
        ("Misc", "Router", "admin", "router-old", "http://192.168.0.1", "model X"),
    ]
    for g, title, user, pw, url, notes in data:
        e = kp.add_entry(groups[g], title, user, pw, url=url, notes=notes or None)
        stamp(e, T0, T0)
    stamp(root, T0, T0)
    kp.save()
    return kp


def add_deleted_object(kp, uuid_obj, t):
    root = kp.tree.getroot().find("Root")
    do = root.find("DeletedObjects")
    if do is None:
        do = etree.SubElement(root, "DeletedObjects")
    d = etree.SubElement(do, "DeletedObject")
    etree.SubElement(d, "UUID").text = base64.b64encode(uuid_obj.bytes).decode()
    etree.SubElement(d, "DeletionTime").text = kp._encode_time(t)


def make_a(base, path):
    shutil.copy(base, path)
    kp = PyKeePass(str(path), password=PW["base"])
    kp.password = PW["A"]
    edit(entry(kp, None, "Amazon"), T1, url="https://www.amazon.de/login")       # only A: URL
    edit(entry(kp, None, "Bank"), T1, password="bank-A-new")                       # both: password (A older)
    # A trashes "Shop" (moves to recycle bin)
    shop = entry(kp, None, "Shop")
    kp.trash_entry(shop)
    shop._set_times_property("LocationChanged", T1)
    stamp(kp.recyclebin_group, T1, T1)
    # A creates a new entry
    e = kp.add_entry(kp.find_groups(name="Misc", first=True), "New Laptop PIN", "", "1234")
    stamp(e, T4, T4)
    # A independently creates Netflix
    e = kp.add_entry(kp.find_groups(name="Internet", first=True), "Netflix", "family@mail.com", "nfx-A")
    stamp(e, T1, T1)
    # A renames group Email -> Mail
    g = kp.find_groups(name="Email", first=True)
    g.name = "Mail"
    stamp(g, T1)
    # A adds a protected custom field
    vpn = entry(kp, None, "VPN")
    vpn.save_history()
    vpn.set_custom_property("OTP seed", "JBSWY3DPEHPK3PXP", protect=True)
    stamp(vpn, T4)
    # A deletes "Gym" (B modifies it later -> conflict should suggest re-adding)
    gym = entry(kp, None, "Gym")
    add_deleted_object(kp, gym.uuid, T1)
    kp.delete_entry(gym)
    # Router: edits without any history on both sides -> no common ancestor
    r = entry(kp, None, "Router")
    r.password = "router-A"
    stamp(r, T1)
    kp.save()


def make_b(base, path):
    shutil.copy(base, path)
    kp = PyKeePass(str(path), password=PW["base"])
    kp.password = PW["B"]
    edit(entry(kp, None, "GitHub"), T2, password="gh-B-new")                       # only B: password
    edit(entry(kp, None, "Amazon"), T2, notes="Prime member\nPrime cancelled 2026-04")  # only B: notes
    edit(entry(kp, None, "Bank"), T3, password="bank-B-newest")                    # both: password (B newer)
    # B deletes "Old Forum" permanently
    of = entry(kp, None, "Old Forum")
    add_deleted_object(kp, of.uuid, T2)
    kp.delete_entry(of)
    # B creates group Travel with an entry
    g = kp.add_group(kp.root_group, "Travel")
    stamp(g, T2, T2)
    e = kp.add_entry(g, "Airline", "flyer", "miles-pw", url="https://airline.example")
    stamp(e, T2, T2)
    # B independently creates Netflix
    e = kp.add_entry(kp.find_groups(name="Internet", first=True), "Netflix", "family@mail.com", "nfx-B")
    stamp(e, T3, T3)
    # B adds an attachment to Server
    srv = entry(kp, None, "Server")
    srv.save_history()
    srv.add_attachment(kp.add_binary(ATTACHMENT), "server.key")
    srv.notes = "line 1\nline 2 changed\nline 3\nline 4"
    stamp(srv, T3)
    # B modifies Gym after A deleted it
    edit(entry(kp, None, "Gym"), T2, notes="locker 12, renewed")
    # Router edit without history
    r = entry(kp, None, "Router")
    r.password = "router-B"
    r.url = "http://192.168.1.1"
    stamp(r, T2)
    # Calendar: edited and reverted -> same content, different history/mtime
    cal = entry(kp, None, "Calendar")
    edit(cal, T2, notes="temp")
    edit(cal, T3, notes="shared calendar")
    kp.save()


def main(out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    make_base(out / "base.kdbx")
    make_a(out / "base.kdbx", out / "A.kdbx")
    make_b(out / "base.kdbx", out / "B.kdbx")
    print(f"wrote {out}/base.kdbx, A.kdbx (pw {PW['A']}), B.kdbx (pw {PW['B']})")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "testdata")
