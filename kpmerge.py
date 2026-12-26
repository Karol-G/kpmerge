#!/usr/bin/env python3
"""kpmerge - interactively merge two out-of-sync KeePass 2 (.kdbx) databases.

Usage:
    kpmerge A.kdbx B.kdbx [-o merged.kdbx] [--label-a computer --label-b phone]

Both databases are opened read-only (they are never written to unless you explicitly
choose one of them as output path). Entries and groups are matched by their KeePass
UUID, which is identical in both files because they are copies of the same database.

Every difference is shown with the relevant field diffs and timestamps, together with a
suggestion. Suggestions use a three-way comparison: the most recent entry version that
exists in *both* histories is the common ancestor, so a field changed on only one side is
taken from that side; a field changed on both sides is taken from the more recently
modified side. Nothing is lost: when one version of an entry wins, the other version is
stored in the entry's history, and the histories of both sides are merged.
"""
from __future__ import annotations

import argparse
import atexit
import base64
import copy
import difflib
import getpass
import hashlib
import os
import re
import shutil
import signal
import sys
import traceback
import uuid as uuidlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from lxml import etree
from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

__version__ = "1.0.0"

TIME_TAGS = {"CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime",
             "LocationChanged", "DeletionTime"}
STD_STRINGS = ["Title", "UserName", "Password", "URL", "Notes"]
SIMPLE_FIELD_TAGS = {  # display name -> XML child tags copied as a unit
    "Tags": ["Tags"],
    "Icon": ["IconID", "CustomIconUUID"],
    "Foreground color": ["ForegroundColor"],
    "Background color": ["BackgroundColor"],
    "Override URL": ["OverrideURL"],
    "Auto-Type": ["AutoType"],
    "Name": ["Name"],
    "Group notes": ["Notes"],
}
LOCATION = "Location"


# ----------------------------------------------------------------------------- helpers

ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def pad(text: str, width: int) -> str:
    """Left-justify text to a visible width (ignoring ANSI color codes)."""
    return text + " " * max(0, width - len(ANSI_RE.sub("", text)))


def uid(el) -> bytes:
    return base64.b64decode(el.findtext("UUID") or "")


def uid_str(u: bytes) -> str:
    try:
        return str(uuidlib.UUID(bytes=u))
    except ValueError:
        return u.hex()


def new_uuid_text() -> str:
    return base64.b64encode(uuidlib.uuid4().bytes).decode()


def fmt_time(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def field_label(name: str) -> str:
    if name.startswith("str:"):
        key = name[4:]
        return key if key in STD_STRINGS else f'Custom field "{key}"'
    if name == "Group notes":
        return "Notes"
    return name


def field_sort_key(name: str):
    if name.startswith("str:"):
        k = name[4:]
        return (0, STD_STRINGS.index(k)) if k in STD_STRINGS else (1, k.lower())
    order = ["Name", "Group notes", "Tags", "Attachments", "Icon", "Expires", "Foreground color",
             "Background color", "Override URL", "Auto-Type", LOCATION]
    return (2, order.index(name) if name in order else 99)


def insert_child(parent, child):
    """Insert a field element before History/Entry/Group children (KeePass element order)."""
    for i, c in enumerate(parent):
        if c.tag in ("History", "Entry", "Group"):
            parent.insert(i, child)
            return
    parent.append(child)


# ----------------------------------------------------------------------------- database wrapper

class Db:
    def __init__(self, kp: PyKeePass, label: str, path: Path):
        self.kp = kp
        self.label = label
        self.path = Path(path)
        self.xml = kp.tree.getroot()
        self.refresh()

    def refresh(self):
        self.bins = self.kp.binaries
        self.root_group = self.xml.find("Root/Group")
        self.groups = {uid(g): g for g in self.root_group.iter("Group")}
        self.entries = {}
        for g in self.groups.values():
            for e in g.findall("Entry"):
                self.entries[uid(e)] = e
        self.deleted = {}
        for d in self.xml.findall("Root/DeletedObjects/DeletedObject"):
            self.deleted[uid(d)] = self.decode_time(d.findtext("DeletionTime"))

    def decode_time(self, text):
        if not text:
            return None
        try:
            return self.kp._decode_time(text)
        except Exception:
            return None

    def encode_time(self, dt: datetime) -> str:
        if self.kp.version < (4, 0):
            return dt.astimezone(timezone.utc).strftime(KEEPASS_TIME_FMT)
        return self.kp._encode_time(dt)

    def time(self, el, tag):
        return self.decode_time(el.findtext(f"Times/{tag}"))

    def mtime(self, el):
        return self.time(el, "LastModificationTime")

    def path_of_group(self, g) -> str:
        names = []
        while g is not None and g.tag == "Group" and g is not self.root_group:
            names.append(g.findtext("Name") or "?")
            g = g.getparent()
        return "/".join(reversed(names)) if names else "(root)"

    def location(self, el) -> str:
        return self.path_of_group(el.getparent())

    def title(self, el) -> str:
        if el.tag == "Group":
            return el.findtext("Name") or "(unnamed group)"
        for s in el.findall("String"):
            if s.findtext("Key") == "Title":
                return s.findtext("Value") or "(no title)"
        return "(no title)"

    def string(self, el, key) -> str:
        for s in el.findall("String"):
            if s.findtext("Key") == key:
                return s.findtext("Value") or ""
        return ""

    def binary_data(self, value_el) -> bytes:
        ref = value_el.get("Ref")
        if ref is not None:
            return self.bins[int(ref)]
        return base64.b64decode(value_el.text or "")

    def history(self, el):
        h = el.find("History")
        return list(h.findall("Entry")) if h is not None else []

    def is_recycle_bin(self, g) -> bool:
        rb = self.xml.findtext("Meta/RecycleBinUUID")
        return bool(rb) and g is not None and g.findtext("UUID") == rb

    def snapshot(self, el) -> tuple[dict, set]:
        """Comparable/displayable field values (without location) + set of secret field names."""
        d, secret = {}, set()
        if el.tag == "Entry":
            for s in el.findall("String"):
                k = s.findtext("Key")
                v = s.find("Value")
                text = (v.text if v is not None else None) or ""
                if text:
                    d["str:" + k] = text
                if k == "Password" or (v is not None and v.get("Protected") == "True"):
                    secret.add("str:" + k)
            tags = sorted(t.strip() for t in re.split(r"[;,]", el.findtext("Tags") or "") if t.strip())
            if tags:
                d["Tags"] = ", ".join(tags)
            att = []
            for b in el.findall("Binary"):
                v = b.find("Value")
                data = self.binary_data(v) if v is not None else b""
                att.append(f"{b.findtext('Key')} ({len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()[:12]})")
            if att:
                d["Attachments"] = "\n".join(sorted(att))
            if el.findtext("Times/Expires") == "True":
                d["Expires"] = fmt_time(self.time(el, "ExpiryTime"))
            for tag, name in [("ForegroundColor", "Foreground color"), ("BackgroundColor", "Background color"),
                              ("OverrideURL", "Override URL")]:
                if el.findtext(tag):
                    d[name] = el.findtext(tag)
            at = el.find("AutoType")
            if at is not None:
                parts = []
                if at.findtext("Enabled") == "False":
                    parts.append("disabled")
                if at.findtext("DefaultSequence"):
                    parts.append(f"sequence: {at.findtext('DefaultSequence')}")
                for a in at.findall("Association"):
                    if not (a.findtext("Window") or a.findtext("KeystrokeSequence")):
                        continue
                    parts.append(f"window '{a.findtext('Window')}' -> {a.findtext('KeystrokeSequence')}")
                if parts:
                    d["Auto-Type"] = "\n".join(parts)
        else:
            d["Name"] = el.findtext("Name") or ""
            if el.findtext("Notes"):
                d["Group notes"] = el.findtext("Notes")
        icon = el.findtext("IconID") or "0"
        cu = el.findtext("CustomIconUUID")
        d["Icon"] = f"#{icon}" + (f" + custom icon {self.custom_icon_hash(cu)}" if cu else "")
        return d, secret

    def custom_icon_hash(self, text) -> str:
        for i in self.xml.findall("Meta/CustomIcons/Icon"):
            if i.findtext("UUID") == text:
                return hashlib.sha256((i.findtext("Data") or "").encode()).hexdigest()[:10]
        return "?"

    def versions(self, el):
        """All (mtime, snapshot) versions of an entry: history items + current."""
        return [(self.mtime(v), self.snapshot(v)[0]) for v in self.history(el) + [el]]


# ----------------------------------------------------------------------------- plan model

@dataclass
class FieldDiff:
    name: str
    a: str | None
    b: str | None
    base: str | None
    has_base: bool
    suggest: str  # 'a' | 'b'
    reason: str
    secret: bool


@dataclass
class Item:
    kind: str           # entry_both, entry_only_a, entry_only_b, entry_dup, group_both, group_only_a, group_only_b
    a: object = None    # element in A (== output tree)
    b: object = None    # element in B
    options: dict = field(default_factory=dict)   # key -> description
    suggestion: str = ""
    reason: str = ""
    fields: list = field(default_factory=list)    # FieldDiff
    base_time: datetime | None = None
    decision: str | None = None
    field_choices: dict = field(default_factory=dict)  # field name -> 'a'|'b' (merge / custom)
    note: str = ""

    @property
    def is_group(self):
        return self.kind.startswith("group")


# ----------------------------------------------------------------------------- merge engine

class Merger:
    def __init__(self, a: Db, b: Db):
        self.A, self.B = a, b
        self.n_entries_a, self.n_entries_b = len(a.entries), len(b.entries)
        self.n_groups_a, self.n_groups_b = len(a.groups), len(b.groups)
        self.items: list[Item] = []
        self.auto_identical = 0
        self.auto_history: list[tuple] = []   # (a_el, b_el) entries with equal content but differing history
        self.log: list[str] = []
        self._bin_index = None
        self._bins_cache = None
        self._icon_index = None
        self.history_trimmed = 0
        self.new_deletions: dict[bytes, datetime] = {}

    # ---------------- planning
    def plan(self):
        A, B = self.A, self.B
        # groups
        for u, bg in B.groups.items():
            if bg is B.root_group:
                continue
            if u in A.groups:
                ag = A.groups[u]
                diffs = self._field_diffs(ag, bg, use_history=False)
                if diffs:
                    self.items.append(self._both_item("group_both", ag, bg, diffs, None))
            else:
                self.items.append(self._only_item("group_only_b", None, bg))
        for u, ag in A.groups.items():
            if ag is not A.root_group and u not in B.groups:
                self.items.append(self._only_item("group_only_a", ag, None))

        # entries
        only_a, only_b, entry_items = [], [], []
        for u, ae in A.entries.items():
            if u in B.entries:
                be = B.entries[u]
                base_t, base = self._common_ancestor(ae, be)
                diffs = self._field_diffs(ae, be, use_history=True, base=base, has_base=base_t is not None)
                if diffs:
                    entry_items.append(self._both_item("entry_both", ae, be, diffs, base_t))
                else:
                    self.auto_identical += 1
                    if self._history_keys(A, ae) != self._history_keys(B, be) or A.mtime(ae) != B.mtime(be):
                        self.auto_history.append((ae, be))
            else:
                only_a.append(ae)
        only_b = [be for u, be in B.entries.items() if u not in A.entries]

        # entries created independently on both sides with same title + username
        def dkey(db, e):
            t = db.string(e, "Title").strip().lower()
            return (t, db.string(e, "UserName").strip().lower()) if t else None
        b_by_key = {}
        for be in only_b:
            b_by_key.setdefault(dkey(B, be), []).append(be)
        paired_b = set()
        for ae in only_a:
            k = dkey(A, ae)
            cands = [be for be in b_by_key.get(k, []) if id(be) not in paired_b] if k else []
            if cands and uid(ae) not in B.deleted and uid(cands[0]) not in A.deleted:
                be = cands[0]
                paired_b.add(id(be))
                entry_items.append(self._dup_item(ae, be))
            else:
                entry_items.append(self._only_item("entry_only_a", ae, None))
        for be in only_b:
            if id(be) not in paired_b:
                entry_items.append(self._only_item("entry_only_b", None, be))

        def sort_key(it):
            db, el = (A, it.a) if it.a is not None else (B, it.b)
            return (db.location(el).lower(), db.title(el).lower())
        entry_items.sort(key=sort_key)
        self.items.extend(entry_items)
        return self.items

    def projected_entries(self) -> int:
        """Number of entries the merged database will have with the current decisions."""
        n = self.n_entries_a
        for it in self.items:
            d = it.decision or it.suggestion
            if (it.kind, d) in (("entry_only_b", "i"), ("entry_dup", "k"), ("entry_both", "k")):
                n += 1
            elif (it.kind, d) == ("entry_only_a", "d"):
                n -= 1
        return n

    def _history_keys(self, db, el):
        return sorted((str(t), tuple(sorted(s.items()))) for t, s in db.versions(el))

    def _common_ancestor(self, ae, be):
        bvers = self.B.versions(be)
        best = (None, None)
        for t, snap in self.A.versions(ae):
            if t is None:
                continue
            if any(bt == t and bs == snap for bt, bs in bvers):
                if best[0] is None or t > best[0]:
                    best = (t, snap)
        return best

    def _newer(self, ta, tb) -> str:
        if ta is None and tb is None:
            return "a"
        if ta is None:
            return "b"
        if tb is None:
            return "a"
        return "b" if tb > ta else "a"

    def _field_diffs(self, ael, bel, use_history, base=None, has_base=False):
        A, B = self.A, self.B
        sa, seca = A.snapshot(ael)
        sb, secb = B.snapshot(bel)
        ta, tb = A.mtime(ael), B.mtime(bel)
        newer = self._newer(ta, tb)
        side_name = {"a": A.label, "b": B.label}
        diffs = []
        for name in sorted(set(sa) | set(sb), key=field_sort_key):
            va, vb = sa.get(name), sb.get(name)
            if va == vb:
                continue
            vbase = base.get(name) if base is not None else None
            if has_base and va == vbase:
                sug, why = "b", f"only {side_name['b']} changed it since the common version"
            elif has_base and vb == vbase:
                sug, why = "a", f"only {side_name['a']} changed it since the common version"
            elif has_base:
                sug, why = newer, f"changed on both sides; {side_name[newer]} was modified more recently"
            else:
                sug, why = newer, f"{side_name[newer]} was modified more recently"
                if ta == tb:
                    why = f"same modification time; defaulting to {A.label}"
            diffs.append(FieldDiff(name, va, vb, vbase, has_base, sug, why, name in seca | secb))
        # location (parent group)
        pa, pb = ael.getparent(), bel.getparent()
        if uid(pa) != uid(pb):
            la, lb = A.time(ael, "LocationChanged"), B.time(bel, "LocationChanged")
            sug = self._newer(la, lb) if (la or lb) and la != lb else newer
            why = f"{side_name[sug]} moved it more recently" if (la or lb) and la != lb else \
                f"{side_name[sug]} was modified more recently"
            diffs.append(FieldDiff(LOCATION, A.location(ael), B.location(bel), None, False, sug, why, False))
        return diffs

    def _both_item(self, kind, ael, bel, diffs, base_t):
        it = Item(kind, ael, bel, fields=diffs, base_time=base_t)
        sides = {d.suggest for d in diffs}
        it.field_choices = {d.name: d.suggest for d in diffs}
        it.options = {"a": f"keep {self.A.label}'s version", "b": f"take {self.B.label}'s version"}
        if len(sides) > 1:
            it.options["m"] = "merge: take each field as suggested"
        it.options["f"] = "pick field by field"
        if kind == "entry_both":
            it.options["k"] = f"keep both ({self.B.label}'s version is added as a separate entry)"
        if len(sides) == 1:
            s = sides.pop()
            it.suggestion = s
            it.reason = f"every differing field favours {self.A.label if s == 'a' else self.B.label}"
        else:
            it.suggestion = "m"
            it.reason = "the fields favour different sides"
        if kind == "entry_both":
            it.note = ("The version that is not taken is kept in the entry history; "
                       "histories of both sides are merged.")
        return it

    def _only_item(self, kind, ael, bel):
        A, B = self.A, self.B
        it = Item(kind, ael, bel)
        what = "group" if kind.startswith("group") else "entry"
        if kind.endswith("only_a"):
            u, t = uid(ael), A.mtime(ael)
            it.options = {"k": f"keep the {what}", "d": f"delete the {what}"}
            if u in B.deleted:
                dt = B.deleted[u]
                if t is None or dt is None or dt >= t:
                    it.suggestion, it.reason = "d", f"it was deleted in {B.label} on {fmt_time(dt)}, after its last change in {A.label}"
                else:
                    it.suggestion, it.reason = "k", f"it was deleted in {B.label} on {fmt_time(dt)}, but modified in {A.label} afterwards"
            else:
                it.suggestion, it.reason = "k", f"it is new in {A.label} (no trace of it in {B.label})"
        else:
            u, t = uid(bel), B.mtime(bel)
            it.options = {"i": f"add the {what} from {B.label}", "s": "skip it (do not add)"}
            if u in A.deleted:
                dt = A.deleted[u]
                if t is None or dt is None or dt >= t:
                    it.suggestion, it.reason = "s", f"it was deleted in {A.label} on {fmt_time(dt)}, after its last change in {B.label}"
                else:
                    it.suggestion, it.reason = "i", f"it was deleted in {A.label} on {fmt_time(dt)}, but modified in {B.label} afterwards"
            else:
                it.suggestion, it.reason = "i", f"it is new in {B.label} (no trace of it in {A.label})"
        return it

    def _dup_item(self, ael, bel):
        it = Item("entry_dup", ael, bel)
        it.fields = self._field_diffs(ael, bel, use_history=False)
        it.fields = [f for f in it.fields if f.name != LOCATION] + \
            [f for f in it.fields if f.name == LOCATION]
        la, lb = self.A.label, self.B.label
        it.options = {"k": "keep both entries", "a": f"keep only {la}'s entry (drop {lb}'s)",
                      "b": f"keep only {lb}'s entry (delete {la}'s)"}
        content = [f for f in it.fields if f.name != LOCATION]
        if not content:
            it.suggestion, it.reason = "a", "both entries have identical content"
        else:
            it.suggestion, it.reason = "k", "contents differ, so keeping both is safest"
        return it

    # ---------------- applying
    def apply(self):
        A = self.A
        self._bin_index = {hashlib.sha256(d).digest(): i for i, d in enumerate(A.bins)}
        groups_b = [it for it in self.items if it.kind == "group_only_b"]
        groups_both = [it for it in self.items if it.kind == "group_both"]
        groups_a = [it for it in self.items if it.kind == "group_only_a"]
        entries = [it for it in self.items if not it.is_group]

        b_order = {id(g): i for i, g in enumerate(self.B.root_group.iter("Group"))}
        for it in sorted(groups_b, key=lambda i: b_order[id(i.b)]):
            if it.decision == "i":
                g = self.import_el(it.b)
                for c in list(g):
                    if c.tag in ("Entry", "Group"):
                        g.remove(c)
                parent = self._resolve_parent(it.b)
                parent.append(g)
                A.refresh()
                self.log.append(f"added group '{A.path_of_group(g)}' from {self.B.label}")
        for it in groups_both:
            self._apply_both(it)
        for it in entries:
            self._apply_entry(it)
        for (ae, be) in self.auto_history:
            self._merge_history(ae, self._import_versions(be, include_current=False))
        for it in groups_a:
            if it.decision == "d":
                g = it.a
                parent = g.getparent()
                kept = [c for c in g if c.tag in ("Entry", "Group")]
                for c in kept:
                    g.remove(c)
                    parent.append(c)
                if kept:
                    self.log.append(f"group '{A.path_of_group(g)}' still had {len(kept)} kept item(s); "
                                    f"moved them to '{A.path_of_group(parent)}'")
                path = A.path_of_group(g)
                parent.remove(g)
                self.new_deletions[uid(g)] = self.B.deleted.get(uid(g)) or datetime.now(timezone.utc)
                self.log.append(f"deleted group '{path}'")
        self._fix_recycle_bin()
        self._finalize_deleted_objects()
        self.binaries_removed = compact_binaries(A.kp)
        A.refresh()
        if self.history_trimmed:
            self.log.append(f"removed {self.history_trimmed} oldest history version(s) beyond the database's "
                            f"history limits (as KeePass does)")
        if self.binaries_removed:
            self.log.append(f"dropped {self.binaries_removed} unreferenced/duplicate attachment blob(s)")

    def _fix_recycle_bin(self):
        """If A has no (existing) recycle bin but B's recycle bin group was added, adopt it."""
        A, B = self.A, self.B
        A.refresh()
        ra, rb = A.xml.find("Meta/RecycleBinUUID"), B.xml.findtext("Meta/RecycleBinUUID")
        if ra is None or not rb:
            return
        a_ok = ra.text and base64.b64decode(ra.text) in A.groups
        if not a_ok and base64.b64decode(rb) in A.groups:
            ra.text = rb
            self.log.append(f"adopted {B.label}'s recycle bin group as recycle bin")

    def _apply_entry(self, it):
        A, B = self.A, self.B
        if it.kind == "entry_both":
            if it.decision == "k":
                self._merge_history(it.a, [])
                self._add_copy_of_b(it.b, rename=True)
            else:
                self._apply_both(it)
        elif it.kind == "entry_only_a":
            if it.decision == "d":
                path = f"{A.location(it.a)}/{A.title(it.a)}"
                it.a.getparent().remove(it.a)
                self.new_deletions[uid(it.a)] = B.deleted.get(uid(it.a)) or datetime.now(timezone.utc)
                self.log.append(f"deleted entry '{path}'")
        elif it.kind == "entry_only_b":
            if it.decision == "i":
                e = self.import_el(it.b)
                self._resolve_parent(it.b).append(e)
                self.log.append(f"added entry '{A.location(e)}/{A.title(e)}' from {B.label}")
        elif it.kind == "entry_dup":
            if it.decision == "k":
                self._add_copy_of_b(it.b, rename=False, keep_uuid=True)
            elif it.decision == "b":
                path = f"{A.location(it.a)}/{A.title(it.a)}"
                parent = it.a.getparent()
                parent.remove(it.a)
                self.new_deletions[uid(it.a)] = datetime.now(timezone.utc)
                e = self.import_el(it.b)
                self._resolve_parent(it.b).append(e)
                self.log.append(f"replaced entry '{path}' by {B.label}'s separately created entry")

    def _add_copy_of_b(self, bel, rename, keep_uuid=False):
        e = self.import_el(bel)
        if not keep_uuid:
            nu = new_uuid_text()
            for u in [e.find("UUID")] + [h.find("UUID") for h in e.findall("History/Entry")]:
                if u is not None:
                    u.text = nu
        if rename:
            for s in e.findall("String"):
                if s.findtext("Key") == "Title":
                    s.find("Value").text = f"{s.findtext('Value') or ''} [{self.B.label}]"
        self._resolve_parent(bel).append(e)
        self.log.append(f"added entry '{self.A.location(e)}/{self.A.title(e)}' from {self.B.label} as separate entry")

    def _apply_both(self, it):
        """Apply a/b/m/f decision on an element existing in both databases."""
        A, B = self.A, self.B
        is_entry = it.kind == "entry_both"
        if it.decision == "a":
            choices = {f.name: "a" for f in it.fields}
        elif it.decision == "b":
            choices = {f.name: "b" for f in it.fields}
        else:
            choices = dict(it.field_choices)
        take_b = [n for n, s in choices.items() if s == "b"]
        target = it.a
        label = f"{A.location(target)}/{A.title(target)}"
        old_a_current = self._strip_history(copy.deepcopy(it.a)) if is_entry else None

        if take_b:
            if all(s == "b" for s in choices.values()):
                # wholesale: B's element replaces A's (keeping A's position unless location from B)
                new = self.import_el(it.b)
                if is_entry:
                    h = new.find("History")
                    if h is not None:
                        new.remove(h)
                else:
                    for c in list(new):
                        if c.tag in ("Entry", "Group"):
                            new.remove(c)
                    for c in [c for c in target if c.tag in ("Entry", "Group")]:
                        target.remove(c)
                        new.append(c)
                parent = target.getparent()
                hist = target.find("History") if is_entry else None
                parent.replace(target, new)
                if hist is not None:
                    new.append(hist)
                target = new
            else:
                for name in take_b:
                    if name != LOCATION:
                        self._copy_field(target, it.b, name)
                now = datetime.now(timezone.utc)
                for tag in ("LastModificationTime",):
                    t = target.find(f"Times/{tag}")
                    if t is not None:
                        t.text = A.encode_time(now)
            if LOCATION in take_b:
                dest = self._resolve_parent(it.b)
                if dest is target or self._is_descendant(dest, target):
                    self.log.append(f"could not move '{label}' into its own subgroup; kept {A.label}'s location")
                else:
                    target.getparent().remove(target)
                    dest.append(target)
                    lc_b = it.b.findtext("Times/LocationChanged")
                    t = target.find("Times/LocationChanged")
                    if t is not None and lc_b:
                        t.text = A.encode_time(B.decode_time(lc_b))
        if is_entry:
            losers = []     # current versions that were not (completely) taken
            if not take_b or any(s == "a" for s in choices.values()):
                losers.append(self._strip_history(self.import_el(it.b)))
            if take_b:
                losers.append(old_a_current)
            self._merge_history(target, self._import_versions(it.b, include_current=False), losers)
        A.refresh()
        it.a = target
        if take_b:
            self.log.append(f"updated {'entry' if is_entry else 'group'} '{label}' "
                            f"(from {B.label}: {', '.join(field_label(n) for n in take_b)})")

    def _is_descendant(self, el, ancestor):
        p = el.getparent()
        while p is not None:
            if p is ancestor:
                return True
            p = p.getparent()
        return False

    def _strip_history(self, el):
        h = el.find("History")
        if h is not None:
            el.remove(h)
        return el

    def _import_versions(self, bel, include_current):
        out = [self.import_el(h) for h in self.B.history(bel)]
        if include_current:
            out.append(self._strip_history(self.import_el(bel)))
        return out

    def _merge_history(self, target, extra, losers=()):
        """Union of target's history and extra versions, sorted, limited like KeePass does.

        As in KeePass's own synchronisation, versions with the same modification time are the same
        version (apps differ in trivia such as storing empty fields), so only the first is kept.
        The exception are `losers`, the current versions the user decided against: they are kept
        whenever their content differs, even if both sides were modified in the same second.
        """
        A = self.A
        h = target.find("History")
        items = list(h.findall("Entry")) if h is not None else []
        cur_key = self._version_key(target)
        seen, merged = set(), []
        for e in items + extra:
            k = self._version_key(e)
            if k in seen or k == cur_key:
                continue
            seen.add(k)
            merged.append(e)
        for e in losers:
            k = self._version_key(e)
            same_time = [v for v in [target] + merged if self._version_key(v) == k]
            if all(A.snapshot(v)[0] != A.snapshot(e)[0] for v in same_time):
                merged.append(e)
        merged.sort(key=lambda e: A.mtime(e) or datetime.min.replace(tzinfo=timezone.utc))
        if h is None:
            if not merged:
                return
            h = etree.SubElement(target, "History")
        for c in list(h):
            h.remove(c)
        tu = target.findtext("UUID")
        for e in merged:
            u = e.find("UUID")
            if u is not None:
                u.text = tu
            h.append(e)
        self._enforce_history_limits(target)

    def _version_key(self, e):
        t = self.A.mtime(e)
        if t is not None:
            return ("t", t.replace(microsecond=0))
        strings = tuple(sorted((s.findtext("Key"), s.findtext("Value") or "") for s in e.findall("String")
                               if s.findtext("Value")))
        return ("c", strings)

    def _entry_size(self, e) -> int:
        size = len(etree.tostring(e))
        for b in e.findall("Binary"):
            v = b.find("Value")
            if v is not None and v.get("Ref") is not None:
                size += len(self.A.kp.binaries[int(v.get("Ref"))]) if self._bins_cache is None else \
                    len(self._bins_cache[int(v.get("Ref"))])
        return size

    def _enforce_history_limits(self, target):
        """Apply the database's HistoryMaxItems / HistoryMaxSize (oldest versions go first), like KeePass."""
        meta = self.A.xml.find("Meta")
        try:
            max_items = int(meta.findtext("HistoryMaxItems") or -1)
            max_size = int(meta.findtext("HistoryMaxSize") or -1)
        except ValueError:
            return
        h = target.find("History")
        if h is None:
            return
        items = list(h.findall("Entry"))
        while max_items >= 0 and len(items) > max_items:
            h.remove(items.pop(0))
            self.history_trimmed += 1
        if max_size >= 0:
            self._bins_cache = self.A.kp.binaries
            sizes = [self._entry_size(e) for e in items]
            while items and sum(sizes) > max_size:
                h.remove(items.pop(0))
                sizes.pop(0)
                self.history_trimmed += 1
            self._bins_cache = None

    def _copy_field(self, target, bel, name):
        A = self.A
        if name.startswith("str:"):
            key = name[4:]
            for s in target.findall("String"):
                if s.findtext("Key") == key:
                    target.remove(s)
            for s in bel.findall("String"):
                if s.findtext("Key") == key:
                    insert_child(target, copy.deepcopy(s))
        elif name == "Attachments":
            for b in target.findall("Binary"):
                target.remove(b)
            for b in bel.findall("Binary"):
                nb = self.import_el(b)
                insert_child(target, nb)
        elif name == "Expires":
            for tag in ("Expires", "ExpiryTime"):
                tt, bt = target.find(f"Times/{tag}"), bel.find(f"Times/{tag}")
                if tt is not None and bt is not None:
                    tt.text = A.encode_time(self.B.decode_time(bt.text)) if tag == "ExpiryTime" else bt.text
        elif name in SIMPLE_FIELD_TAGS:
            for tag in SIMPLE_FIELD_TAGS[name]:
                for c in target.findall(tag):
                    target.remove(c)
                src = bel.find(tag)
                if src is not None:
                    insert_child(target, self.import_el(src))

    def import_el(self, el):
        """Deep copy an element from B into the A/output tree (times, binaries and icons converted)."""
        A, B = self.A, self.B
        c = copy.deepcopy(el)
        if self._bin_index is None:
            self._bin_index = {hashlib.sha256(d).digest(): i for i, d in enumerate(A.bins)}
        for t in c.iter():
            if t.tag in TIME_TAGS and t.text:
                dt = B.decode_time(t.text)
                if dt is not None:
                    t.text = A.encode_time(dt)
        bins = [c] if c.tag == "Binary" else list(c.iter("Binary"))
        for b in bins:
            v = b.find("Value")
            if v is None:
                continue
            data = B.binary_data(v)
            h = hashlib.sha256(data).digest()
            if h not in self._bin_index:
                self._bin_index[h] = A.kp.add_binary(data)
            v.attrib.pop("Ref", None)
            v.text = None
            v.set("Ref", str(self._bin_index[h]))
        for ci in c.iter("CustomIconUUID"):
            ci.text = self._import_icon(ci.text)
        return c

    def _import_icon(self, text):
        """Make B's custom icon available in A; returns the icon UUID to reference in A.

        An icon with identical image data that A already has is reused (devices that downloaded
        favicons separately store the same image under different UUIDs)."""
        if not text:
            return text
        A, B = self.A, self.B
        meta = A.xml.find("Meta")
        icons = meta.find("CustomIcons")
        if icons is None:
            icons = etree.SubElement(meta, "CustomIcons")
        if self._icon_index is None:
            self._icon_index = {}
            for i in icons.findall("Icon"):
                self._icon_index.setdefault(i.findtext("Data") or "", i.findtext("UUID"))
        if any(i.findtext("UUID") == text for i in icons.findall("Icon")):
            return text
        for i in B.xml.findall("Meta/CustomIcons/Icon"):
            if i.findtext("UUID") == text:
                data = i.findtext("Data") or ""
                if data in self._icon_index:
                    return self._icon_index[data]
                self._icon_index[data] = text
                ni = copy.deepcopy(i)
                for t in ni.iter():
                    if t.tag in TIME_TAGS and t.text:
                        dt = B.decode_time(t.text)
                        if dt is not None:
                            t.text = A.encode_time(dt)
                icons.append(ni)
                return text
        return text

    def _resolve_parent(self, bel):
        """Group in output corresponding to B's parent of bel (or nearest existing ancestor)."""
        A = self.A
        A.refresh()
        g = bel.getparent()
        while g is not None and g.tag == "Group":
            u = uid(g)
            if g is self.B.root_group:
                return A.root_group
            if u in A.groups:
                return A.groups[u]
            g = g.getparent()
        return A.root_group

    def _finalize_deleted_objects(self):
        A, B = self.A, self.B
        A.refresh()
        root = A.xml.find("Root")
        do = root.find("DeletedObjects")
        if do is None:
            do = etree.SubElement(root, "DeletedObjects")
        existing = {uid(d): d for d in do.findall("DeletedObject")}
        for d in B.xml.findall("Root/DeletedObjects/DeletedObject"):
            if uid(d) not in existing:
                nd = self.import_el(d)
                do.append(nd)
                existing[uid(d)] = nd
        for u, t in self.new_deletions.items():
            if u not in existing:
                nd = etree.SubElement(do, "DeletedObject")
                etree.SubElement(nd, "UUID").text = base64.b64encode(u).decode()
                etree.SubElement(nd, "DeletionTime").text = A.encode_time(t)
                existing[u] = nd
        present = set(A.groups) | set(A.entries)
        for u, d in existing.items():
            if u in present:
                do.remove(d)


def compact_binaries(kp: PyKeePass) -> int:
    """Rebuild the attachment pool: drop blobs no entry/history references and merge identical ones.

    KeePass rebuilds the pool like this on every save; pykeepass keeps everything. Returns the
    number of removed blobs."""
    data = kp.binaries
    values = [b.find("Value") for b in kp.tree.getroot().find("Root").iter("Binary")]
    values = [v for v in values if v is not None and v.get("Ref") is not None]
    keep, by_hash, remap = [], {}, {}
    for v in values:
        old = int(v.get("Ref"))
        if old not in remap:
            h = hashlib.sha256(data[old]).digest()
            if h not in by_hash:
                by_hash[h] = len(keep)
                keep.append(old)
            remap[old] = by_hash[h]
        v.set("Ref", str(remap[old]))
    if kp.version >= (4, 0):
        pool = kp.payload.inner_header.binary
        new = [pool[i] for i in keep]
        del pool[:]
        pool.extend(new)
    else:
        bins_el = kp.tree.getroot().find("Meta/Binaries")
        if bins_el is not None:
            elems = {int(e.get("ID")): e for e in bins_el.findall("Binary")}
            for e in list(bins_el):
                bins_el.remove(e)
            for n, i in enumerate(keep):
                elems[i].set("ID", str(n))
                bins_el.append(elems[i])
    return len(data) - len(keep)


def report_compat(ui, kp: PyKeePass, path: Path) -> None:
    """Show whether a saved file passes the strict-reader checks and Bitwarden's size limit."""
    probs = strict_problems(kp)
    size = path.stat().st_size
    if probs:
        ui.out(ui.s(f"  WARNING: strict readers (e.g. Bitwarden) may reject {path.name}: {'; '.join(probs)}",
                    "red", "b"))
    else:
        ui.out("  Format check passed (dates, flags, IDs as strict KDBX readers such as Bitwarden expect).")
    if size > BITWARDEN_MAX_BYTES:
        ui.out(ui.s(f"  Note: {path.name} is {human(size)}, above Bitwarden's import limit of "
                    f"{human(BITWARDEN_MAX_BYTES)}; use the slimmed Bitwarden copy for importing.", "yellow"))


def make_slim_copy(src: Path, dst: Path, password, keyfile, drop_attachments: bool) -> dict:
    """Write a slimmed copy of src for importing into other password managers (e.g. Bitwarden).

    Keeps every live entry with its fields, but drops what importers ignore and what makes the file
    large: entry history, custom icons, the recycle bin and its entries, deletion records and,
    optionally, attachments. The copy uses the same credentials as src. Returns statistics.
    """
    kp = PyKeePass(str(src), password=password, keyfile=keyfile)
    root = kp.tree.getroot()
    meta, tree_root = root.find("Meta"), root.find("Root")
    st = {"history": 0, "recycled": 0, "icons": 0, "attachments": 0}
    for h in list(tree_root.iter("History")):
        st["history"] += len(h.findall("Entry"))
        h.getparent().remove(h)
    rb = meta.find("RecycleBinUUID")
    if rb is not None and rb.text:
        for g in list(tree_root.iter("Group")):
            if g.findtext("UUID") == rb.text and g is not tree_root.find("Group"):
                st["recycled"] = len(list(g.iter("Entry")))
                g.getparent().remove(g)
                break
        rb.text = base64.b64encode(bytes(16)).decode()
    icons = meta.find("CustomIcons")
    if icons is not None:
        st["icons"] = len(icons.findall("Icon"))
        for i in list(icons):
            icons.remove(i)
    for c in list(tree_root.iter("CustomIconUUID")):
        c.getparent().remove(c)
    if drop_attachments:
        for e in list(tree_root.iter("Entry")):
            bins = e.findall("Binary")
            st["attachments"] += len(bins)
            for b in bins:
                e.remove(b)
    do = tree_root.find("DeletedObjects")
    if do is not None:
        for d in list(do):
            do.remove(d)
    compact_binaries(kp)
    save_db(kp, dst)
    chk = PyKeePass(str(dst), password=password, keyfile=keyfile)
    st["entries"] = len([e for e in chk.entries if not e.is_a_history_entry])
    st["size"] = dst.stat().st_size
    return st


def offer_slim_copy(ui, out_path: Path, kp, protected_paths) -> str | None:
    """Ask whether to also save a slimmed copy for Bitwarden; returns a content-free status line."""
    ui.out()
    ui.out("  Optionally, an additional slimmed copy can be saved for importing into Bitwarden: all entries")
    ui.out("  and their fields, but no history, custom icons, recycle bin (trashed entries), deletion records")
    ui.out("  and, if you want, no attachments. Same password as the merged file; the merged file is unchanged.")
    if ui.ask("  Save a slimmed Bitwarden copy too? [y/N]: ").lower() != "y":
        return None
    path = out_path.with_name(f"{out_path.stem}_bitwarden.kdbx")
    ans = ui.ask(f"  Bitwarden copy file [{path}]: ")
    if ans:
        path = Path(ans).expanduser()
    if path.resolve() in protected_paths:
        ui.out(ui.s("  That is an input or the merged file; not writing the Bitwarden copy.", "red"))
        return None
    if path.exists() and ui.ask(f"  {path} exists. Overwrite? [y/N]: ").lower() != "y":
        return None
    att = [(e, a) for e in kp.entries if not e.is_a_history_entry for a in e.attachments]
    drop = True
    if att:
        n_ent = len({id(e._element) for e, _ in att})
        size = sum(len(a.data) for _, a in att)
        drop = ui.ask(f"  Remove attachments from the Bitwarden copy ({len(att)} attachment(s) in {n_ent} "
                      f"entries, {human(size)})? [Y/n]: ").lower() != "n"
    st = make_slim_copy(out_path, path, kp.password, kp.keyfile, drop)
    ui.out(ui.s(f"  Saved Bitwarden copy {path}: {human(st['size'])} "
                f"(merged file: {human(out_path.stat().st_size)}) — verified by re-opening it.", "green", "b"))
    ui.out(f"  {st['entries']} entries; removed: {st['history']} history versions, {st['icons']} custom icons, "
           f"{st['recycled']} entries in the recycle bin"
           + (f", {st['attachments']} attachments" if drop else ""))
    report_compat(ui, PyKeePass(str(path), password=kp.password, keyfile=kp.keyfile), path)
    ui.out("  Import it in Bitwarden with the format \"KeePass (kdbx)\" and the merged file's password.")
    return f"Bitwarden copy written to {path} ({human(st['size'])}, {st['entries']} entries)."


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def db_stats(kp: PyKeePass, path: Path) -> list[str]:
    """Size breakdown with aggregate numbers only (no titles, usernames or other content)."""
    root = kp.tree.getroot()
    data = kp.binaries
    entries = [e for g in root.find("Root/Group").iter("Group") for e in g.findall("Entry")]
    hist = [h for e in entries for h in e.findall("History/Entry")]
    hist_counts = [len(e.findall("History/Entry")) for e in entries]
    refs = [int(v.get("Ref")) for b in root.find("Root").iter("Binary")
            for v in [b.find("Value")] if v is not None and v.get("Ref") is not None]
    used = set(refs)
    hashes = {}
    for i, d in enumerate(data):
        hashes.setdefault(hashlib.sha256(d).digest(), []).append(i)
    dup_bins = [i for ids in hashes.values() for i in ids[1:]]
    cur_refs = {int(v.get("Ref")) for e in entries for b in e.findall("Binary")
                for v in [b.find("Value")] if v is not None and v.get("Ref") is not None}
    icons = root.findall("Meta/CustomIcons/Icon")
    icon_bytes = [len(base64.b64decode(i.findtext("Data") or "")) for i in icons]
    icon_used = {c.text for c in root.find("Root").iter("CustomIconUUID") if c.text}
    icon_data = {}
    for i in icons:
        icon_data.setdefault(i.findtext("Data") or "", []).append(i)
    icon_dups = sum(len(v) - 1 for v in icon_data.values())
    hist_xml = sum(len(etree.tostring(h)) for h in hist)
    meta = root.find("Meta")
    hdr = kp.kdbx.header.value.dynamic_header
    try:
        comp = "compressed" if hdr.compression_flags.data.compression else "NOT compressed"
    except Exception:
        comp = "?"
    max_items, max_size = meta.findtext("HistoryMaxItems"), meta.findtext("HistoryMaxSize")
    over = sum(1 for c in hist_counts if max_items and int(max_items) >= 0 and c > int(max_items))
    return [
        f"{path}: {human(path.stat().st_size)} on disk, KDBX {kp.version[0]}.{kp.version[1]}, {comp}",
        f"  XML (uncompressed, {'attachments excluded' if kp.version >= (4, 0) else 'incl. attachments'}): "
        f"{human(len(etree.tostring(root)))}",
        f"  entries: {len(entries)}, history versions: {len(hist)} "
        f"(max per entry {max(hist_counts, default=0)}; XML {human(hist_xml)})",
        f"  history limits: {max_items} versions / {human(int(max_size)) if max_size and int(max_size) >= 0 else 'none'}"
        f" per entry; entries over the version limit: {over}",
        f"  attachment blobs: {len(data)} = {human(sum(map(len, data)))}; "
        f"used by current entries: {len(cur_refs)} ({human(sum(len(data[i]) for i in cur_refs))}), "
        f"only by history: {len(used - cur_refs)} ({human(sum(len(data[i]) for i in used - cur_refs))}), "
        f"unreferenced: {len(set(range(len(data))) - used)} "
        f"({human(sum(len(data[i]) for i in set(range(len(data))) - used))}), "
        f"duplicate content: {len(dup_bins)} ({human(sum(len(data[i]) for i in dup_bins))})",
        f"  custom icons: {len(icons)} = {human(sum(icon_bytes))}; unused: "
        f"{sum(1 for i in icons if i.findtext('UUID') not in icon_used)}, duplicate images: {icon_dups}",
        f"  deletion records: {len(root.findall('Root/DeletedObjects/DeletedObject'))}",
    ]


def stats_main(files) -> int:
    for path, keyfile in files:
        if path is None:
            continue
        try:
            kp, _ = open_db(path, "", keyfile)
        except KeyboardInterrupt:
            return 1
        print("\n".join(db_stats(kp, path)))
    return 0


# ----------------------------------------------------------------------------- terminal UI

class Screen:
    """Private terminal screen (the alternate screen buffer, like less/vim use).

    Everything drawn while it is active never enters the terminal's scrollback and is wiped when
    the program ends - normally, on Ctrl-C, on errors and on SIGTERM/SIGHUP.
    """
    ENTER = "\033[?1049h\033[H\033[2J"
    CLEAR = "\033[H\033[2J\033[3J"
    LEAVE = "\033[H\033[2J\033[3J\033[?1049l"

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self.active = False

    def _write(self, text):
        self.stream.write(text)
        self.stream.flush()

    def enter(self):
        if self.active:
            return
        self._write(self.ENTER)
        self.active = True
        atexit.register(self.leave)
        for name in ("SIGTERM", "SIGHUP"):         # Windows has no SIGHUP
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), self._on_signal)

    def _on_signal(self, signum, frame):
        raise SystemExit(128 + signum)

    def clear(self):
        if self.active:
            self._write(self.CLEAR)

    def leave(self):
        if self.active:
            self.active = False
            self._write(self.LEAVE)


class Style:
    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, *codes):
        if not self.enabled or not codes:
            return text
        m = {"b": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34",
             "magenta": "35", "cyan": "36", "u": "4"}
        return f"\033[{';'.join(m[c] for c in codes)}m{text}\033[0m"


class UI:
    KIND_TITLE = {
        "entry_both": "Entry differs between {a} and {b}",
        "entry_only_a": "Entry exists only in {a}",
        "entry_only_b": "Entry exists only in {b}",
        "entry_dup": "Possible duplicate: same title & username, created separately in {a} and {b}",
        "group_both": "Group differs between {a} and {b}",
        "group_only_a": "Group exists only in {a}",
        "group_only_b": "Group exists only in {b}",
    }

    def __init__(self, merger: Merger | None, color: bool, screen: Screen | None = None):
        self.m = merger
        if merger is not None:
            self.A, self.B = merger.A, merger.B
        self.s = Style(color)
        self.screen = screen or Screen()
        self.reveal = False
        self.auto_rest = False
        self.buf: list[str] = []
        self.flash = ""

    def out(self, text=""):
        """Buffer output; it is drawn on a cleared private screen by the next ask()/render()."""
        self.buf.extend(str(text).split("\n"))

    def render(self):
        """Clear the screen and draw the buffer, paging if it does not fit the terminal."""
        if not self.buf and not self.flash:
            return
        lines = ([self.s(self.flash, "red", "b")] if self.flash else []) + self.buf
        self.buf, self.flash = [], ""
        try:  # ask the terminal itself (LINES/COLUMNS env vars may be stale)
            size = os.get_terminal_size(sys.stdout.fileno())
        except OSError:
            size = shutil.get_terminal_size((100, 40))
        avail = max(5, size.lines - 4)

        def rows(line):
            return max(1, -(-len(ANSI_RE.sub("", line)) // max(1, size.columns)))
        pages, cur, used = [], [], 0
        for line in lines:
            r = rows(line)
            if cur and used + r > avail:
                pages.append(cur)
                cur, used = [], 0
            cur.append(line)
            used += r
        pages.append(cur)
        for n, page in enumerate(pages):
            self.screen.clear()
            sys.stdout.write("\n".join(page) + "\n")
            sys.stdout.flush()
            if n < len(pages) - 1:
                self._input(self.s(f"  -- page {n + 1}/{len(pages)}, Enter for more --", "dim"))

    def _input(self, prompt):
        try:
            return input(prompt)
        except EOFError:
            raise KeyboardInterrupt

    def ask(self, prompt):
        self.render()
        return self._input(prompt).strip()

    # ---------------- value rendering
    def val(self, v, secret, color=None):
        s = self.s
        if v is None or v == "":
            return s("(empty)", "dim")
        if secret and not self.reveal:
            return (s("●" * min(len(v), 16), color) if color else "●" * min(len(v), 16)) + \
                s(f"  ({len(v)} chars, 'r' reveals)", "dim")
        lines = v.split("\n")
        if len(lines) > 1:
            indent = "\n" + " " * (6 + max(len(self.A.label), len(self.B.label), 6) + 2)
            return indent.join(s(x, color) if color else x for x in lines)
        return s(v, color) if color else v

    def side(self, x):
        return self.A.label if x == "a" else self.B.label

    def tag(self, x, color=True):
        """Column label for value lines ('computer:', 'phone:', 'common:'), padded to equal width."""
        w = max(len(self.A.label), len(self.B.label), 6) + 2
        text = {"a": self.A.label, "b": self.B.label}.get(x, x) + ":"
        col = {"a": "red", "b": "green"}.get(x, "dim")
        return pad(self.s(text, col) if color else text, w)

    def print_field_diff(self, f: FieldDiff, show_suggest=True):
        s = self.s
        head = f"  {s('●', 'yellow')} {s(field_label(f.name), 'b')}"
        if show_suggest:
            head += s(f"   → suggest {self.side(f.suggest)}: {f.reason}", "cyan")
        self.out(head)
        multi = any(v and "\n" in v for v in (f.a, f.b)) and not (f.secret and not self.reveal)
        if f.has_base:
            self.out(f"      {self.tag('common')}{self.val(f.base, f.secret)}")
        self.out(f"      {self.tag('a')}{self.val(f.a, f.secret)}")
        self.out(f"      {self.tag('b')}{self.val(f.b, f.secret)}")
        if multi and f.a and f.b:
            self.out(f"      {s(f'line diff {self.A.label} → {self.B.label}:', 'dim')}")
            for line in difflib.unified_diff((f.a or "").split("\n"), (f.b or "").split("\n"), lineterm="", n=1):
                if line.startswith(("---", "+++")):
                    continue
                col = "red" if line.startswith("-") else "green" if line.startswith("+") else \
                    "dim" if line.startswith("@@") else None
                self.out("        " + (s(line, col) if col else line))

    def times_table(self, it: Item):
        A, B, s = self.A, self.B, self.s
        rows = []
        ta, tb = A.mtime(it.a), B.mtime(it.b)
        mark_a = s("  ◀ newer", "yellow") if ta and tb and ta > tb else ""
        mark_b = s("  ◀ newer", "yellow") if ta and tb and tb > ta else ""
        rows.append(("Last modified", fmt_time(ta) + mark_a, fmt_time(tb) + mark_b))
        rows.append(("Created", fmt_time(A.time(it.a, "CreationTime")), fmt_time(B.time(it.b, "CreationTime"))))
        if any(f.name == LOCATION for f in it.fields) or it.kind == "entry_dup":
            rows.append(("Location changed", fmt_time(A.time(it.a, "LocationChanged")),
                         fmt_time(B.time(it.b, "LocationChanged"))))
        if not it.is_group:
            rows.append(("History versions", str(len(A.history(it.a))), str(len(B.history(it.b)))))
        self.out("  " + pad("", 20) + pad(s(A.label, "red", "b"), 42) + s(B.label, "green", "b"))
        for name, va, vb in rows:
            self.out("  " + pad(s(name, "dim"), 20) + pad(va, 42) + vb)
        if it.kind == "entry_both":
            if it.base_time:
                self.out("  " + pad(s("Common version", "dim"), 20) + "last version present in both histories: "
                         + fmt_time(it.base_time))
            else:
                self.out("  " + pad(s("Common version", "dim"), 20) + "none found in the histories "
                         "(suggestions fall back to modification times)")

    def print_full(self, db: Db, el, color):
        s = self.s
        snap, secret = db.snapshot(el)
        for name in sorted(snap, key=field_sort_key):
            self.out("      " + pad(s(field_label(name) + ":", "b"), 22) + " " + self.val(snap[name], name in secret))
        self.out(f"      {s('Created:', 'dim')} {fmt_time(db.time(el, 'CreationTime'))}   "
                 f"{s('Last modified:', 'dim')} {fmt_time(db.mtime(el))}"
                 + (f"   {s('History versions:', 'dim')} {len(db.history(el))}" if el.tag == "Entry" else ""))

    def show(self, it: Item, idx: int, total: int):
        A, B, s = self.A, self.B, self.s
        self.out()
        self.out(s("━" * 100, "blue"))
        self.out(s(f" [{idx}/{total}] {self.KIND_TITLE[it.kind].format(a=A.label, b=B.label)}", "b", "blue"))
        self.out(s("━" * 100, "blue"))
        if it.kind in ("entry_both", "group_both", "entry_dup"):
            what = "Group" if it.is_group else "Entry"
            self.out(f"  {what}: {s(A.title(it.a), 'b')}   in {A.label}: {A.location(it.a)}   in {B.label}: {B.location(it.b)}")
            self.out()
            self.times_table(it)
            self.out()
            if it.kind == "entry_dup" and not it.fields:
                self.out("  No content differences.")
            else:
                self.out(s("  Differences:", "u"))
            for f in it.fields:
                self.print_field_diff(f, show_suggest=it.kind != "entry_dup")
            if it.kind == "entry_dup":
                self.out()
                self.out(f"  {s(A.label + ' entry:', 'red', 'b')}")
                self.print_full(A, it.a, "red")
                self.out(f"  {s(B.label + ' entry:', 'green', 'b')}")
                self.print_full(B, it.b, "green")
        else:
            db, el, other = (A, it.a, B) if it.a is not None else (B, it.b, A)
            rb = s("  (this is the recycle bin)", "magenta") if it.is_group and db.is_recycle_bin(el) else ""
            self.out(f"  {'Group' if it.is_group else 'Entry'}: {s(db.title(el), 'b')}   "
                     f"location: {db.location(el)}{rb}")
            if it.is_group:
                n_e = len(el.findall(".//Entry")) - len(el.findall(".//History/Entry"))
                n_g = len(el.findall(".//Group"))
                self.out(f"  contains {n_e} entries and {n_g} subgroups (in {db.label})")
            self.print_full(db, el, None)
            if uid(el) in other.deleted:
                self.out(s(f"  Deleted in {other.label} on "
                           f"{fmt_time(other.deleted[uid(el)])}", "magenta"))
        if it.note:
            self.out(s(f"  Note: {it.note}", "dim"))
        self.out()
        self.out(f"  {s('Suggestion:', 'b', 'cyan')} {s(it.options[it.suggestion], 'cyan')} — {it.reason}")

    def prompt_item(self, it: Item, idx, total):
        """Returns 'next', 'back', or raises KeyboardInterrupt for quit."""
        s = self.s
        if self.auto_rest:
            it.decision = it.suggestion
            it.field_choices = it.field_choices or {}
            return "next"
        while True:
            self.show(it, idx, total)
            opts = "  ".join(f"[{s(k, 'b')}] {v}" for k, v in it.options.items())
            self.out("  " + opts)
            self.out(s("  [r] reveal/hide secrets  [u] back to previous  [!] accept suggestions for ALL remaining  "
                       "[q] quit without saving", "dim"))
            default = it.decision or it.suggestion
            ans = self.ask(f"  Choice [{default}]: ").lower() or default
            if ans == "r":
                self.reveal = not self.reveal
                continue
            if ans == "u":
                return "back"
            if ans == "q":
                if self.ask("  Really quit without saving? [y/N]: ").lower() == "y":
                    raise KeyboardInterrupt
                continue
            if ans == "!":
                if self.ask("  Accept the suggestion for this and all remaining items? [y/N]: ").lower() == "y":
                    self.auto_rest = True
                    it.decision = it.suggestion
                    return "next"
                continue
            if ans not in it.options:
                self.flash = f"  Unknown choice '{ans}'."
                continue
            if ans == "f":
                if self.pick_fields(it):
                    it.decision = "f"
                    return "next"
                continue
            if ans == "m":
                it.field_choices = {f.name: f.suggest for f in it.fields}
            it.decision = ans
            return "next"

    def pick_fields(self, it: Item) -> bool:
        s = self.s
        choices = {}
        for n, f in enumerate(it.fields, 1):
            self.out(s(f"  Pick a side per field ({n}/{len(it.fields)}) — [a] {self.A.label} / [b] {self.B.label}, "
                       f"Enter = suggestion, [c] cancel", "b"))
            self.out()
            self.print_field_diff(f)
            while True:
                ans = self.ask(f"    {field_label(f.name)}: [a] {self.A.label} / [b] {self.B.label} "
                               f"[{f.suggest}]: ").lower() or f.suggest
                if ans == "c":
                    return False
                if ans in ("a", "b"):
                    choices[f.name] = ans
                    break
        it.field_choices = choices
        return True

    def run(self):
        items = self.m.items
        i = 0
        while i < len(items):
            r = self.prompt_item(items[i], i + 1, len(items))
            i = max(0, i - 1) if r == "back" else i + 1

    # ---------------- summary
    def describe(self, it: Item) -> str:
        A, B = self.A, self.B
        db, el = (A, it.a) if it.a is not None else (B, it.b)
        name = f"{db.location(el)}/{db.title(el)}" if not it.is_group else db.path_of_group(el)
        d = it.decision
        if it.kind in ("entry_both", "group_both"):
            if d == "a":
                return f"= {name}: keep {A.label}'s version" + ("" if it.is_group else f" ({B.label}'s version goes to history)")
            if d == "b":
                return f"~ {name}: take {B.label}'s version ({', '.join(field_label(f.name) for f in it.fields)})"
            if d == "k":
                return f"+ {name}: keep both ({B.label}'s version added as '{B.title(it.b)} [{B.label}]')"
            ch = it.field_choices
            fa = [field_label(n) for n, v in ch.items() if v == "a"]
            fb = [field_label(n) for n, v in ch.items() if v == "b"]
            return f"~ {name}: merge — from {A.label}: {', '.join(fa) or '-'}; from {B.label}: {', '.join(fb) or '-'}"
        if it.kind == "entry_dup":
            return {"k": f"+ {name}: keep both duplicates",
                    "a": f"= {name}: keep {A.label}'s entry, drop {B.label}'s",
                    "b": f"~ {name}: replace {A.label}'s entry by {B.label}'s"}[d]
        what = "group" if it.is_group else "entry"
        return {"k": f"= {name}: keep {what} (only in {A.label})",
                "d": f"- {name}: delete {what}",
                "i": f"+ {name}: add {what} from {B.label}",
                "s": f"= {name}: skip {what} from {B.label}"}[d]

    def summary(self):
        s = self.s
        self.out()
        self.out(s("═" * 100, "magenta"))
        self.out(s(" Summary of the merge", "b", "magenta"))
        self.out(s("═" * 100, "magenta"))
        self.out(f"  Base (file format, settings, default credentials): {self.A.label} = {self.A.path}")
        if not self.m.items:
            self.out("  No differences that need a decision.")
        for n, it in enumerate(self.m.items, 1):
            line = self.describe(it)
            col = {"+": "green", "-": "red", "~": "yellow", "=": None}[line[0]]
            same = it.decision == it.suggestion or (
                it.decision == "f" and it.field_choices == {f.name: f.suggest for f in it.fields})
            sug = "" if same else s("  (differs from suggestion)", "magenta")
            self.out(f"  {n:>3}. " + (s(line, col) if col else line) + sug)
        self.out()
        self.out(f"  Automatic: {self.m.auto_identical} entries identical in both"
                 + (f" ({len(self.m.auto_history)} of them with differing history/timestamps: histories merged)"
                    if self.m.auto_history else ""))
        n_del = len(set(self.B.deleted) - set(self.A.deleted))
        if n_del:
            self.out(f"  Deletion records from {self.B.label} carried over: {n_del}")
        self.out()
        self.out(self.s("  Entries: ", "b") + self.counts(self.m.projected_entries(), projected=True))

    def counts(self, merged: int, projected=False) -> str:
        m = self.m
        return (f"{self.A.label}: {m.n_entries_a}   {self.B.label}: {m.n_entries_b}   "
                f"merged: {merged}{' (expected)' if projected else ''}")


# ----------------------------------------------------------------------------- CLI

ISO_TIME_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?$")
KEEPASS_TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"
USER_TEXT_TAGS = {"Value", "Key"}   # field names/values are user data, never rewritten


def _parse_iso(text: str) -> datetime:
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def normalize_times(kp: PyKeePass) -> int:
    """Write every timestamp exactly as KeePass does; returns the number of rewritten values.

    pykeepass writes times it sets itself in KDBX 3.x as Python isoformat ("...+00:00", often with
    microseconds). KeePass/KeePassXC tolerate that, but strict readers do not: Bitwarden's KDBX
    import (Rust crate `keepass`) accepts only "%Y-%m-%dT%H:%M:%SZ" or base64 and otherwise
    rejects the whole file as corrupt. KDBX 4 times must be base64 (8-byte little-endian seconds).
    """
    v4 = kp.version >= (4, 0)
    n = 0
    for el in kp.tree.getroot().iter():
        if not isinstance(el.tag, str) or el.tag in USER_TEXT_TAGS or not el.text:
            continue
        text = el.text.strip()
        if not ISO_TIME_RE.match(text):
            continue
        dt = _parse_iso(text).replace(microsecond=0)
        new = kp._encode_time(dt) if v4 else dt.strftime(KEEPASS_TIME_FMT)
        if new != el.text:
            el.text = new
            n += 1
    return n


def save_db(kp: PyKeePass, path) -> None:
    """Save in a form strict KDBX readers accept (KeePass, KeePassXC, Bitwarden's importer).

    * timestamps are normalized (see normalize_times)
    * KDBX 3.x: the stale Meta/HeaderHash pykeepass leaves behind is removed. pykeepass rotates the
      header seeds on save without recomputing it, so readers would report "Header doesn't match
      hash". The element is optional; KeePass writes a fresh one on its next save.
    """
    normalize_times(kp)
    if kp.version < (4, 0):
        meta = kp.tree.getroot().find("Meta")
        hh = meta.find("HeaderHash") if meta is not None else None
        if hh is not None:
            meta.remove(hh)
    kp.save(str(path))


BITWARDEN_MAX_BYTES = 10 * 1024 * 1024   # Bitwarden's KDBX import limit (10 MiB)
TIME_ELEMENT_TAGS = TIME_TAGS | {"DatabaseNameChanged", "DatabaseDescriptionChanged", "DefaultUserNameChanged",
                                 "MasterKeyChanged", "RecycleBinChanged", "EntryTemplatesGroupChanged",
                                 "SettingsChanged", "LastModificationTime"}
BOOL_TAGS = {"Expires", "EnableAutoType", "EnableSearching", "IsExpanded", "RecycleBinEnabled",
             "ProtectTitle", "ProtectUserName", "ProtectPassword", "ProtectURL", "ProtectNotes",
             "Enabled", "Compressed"}


def strict_problems(kp: PyKeePass) -> list[str]:
    """Check the rules strict KDBX readers enforce (modelled on the Rust `keepass` crate Bitwarden uses).

    Returns content-free problem descriptions; an empty list means the file should import."""
    probs = []
    root = kp.tree.getroot()
    bad_times = 0
    for el in root.iter():
        if not isinstance(el.tag, str) or el.tag not in TIME_ELEMENT_TAGS or el.text is None:
            continue
        t = el.text.strip()
        try:
            datetime.strptime(t, KEEPASS_TIME_FMT)
            ok = True
        except ValueError:
            try:
                ok = len(base64.b64decode(t, validate=True)) >= 8
            except Exception:
                ok = False
        bad_times += not ok
    if bad_times:
        probs.append(f"{bad_times} timestamp(s) in a format strict readers reject")
    bad_bools = sum(1 for el in root.iter() if isinstance(el.tag, str) and el.tag in BOOL_TAGS
                    and el.text is not None and el.text.strip().lower() not in ("true", "false", "1", "0", "null", ""))
    if bad_bools:
        probs.append(f"{bad_bools} invalid boolean value(s)")
    groups = list(root.find("Root").iter("Group"))
    if any(g.findtext("UUID") in (None, "") or g.find("Name") is None for g in groups):
        probs.append("group without UUID or Name")
    entries = [e for g in groups for e in g.findall("Entry")]
    if any(not e.findtext("UUID") for e in entries):
        probs.append("entry without UUID")
    for what, items in (("entry", entries), ("group", groups)):
        ids = [i.findtext("UUID") for i in items]
        dups = len(ids) - len(set(ids))
        if dups:
            probs.append(f"{dups} duplicate {what} UUID(s)")
    return probs


def open_db(path: Path, label: str, keyfile, max_tries=3) -> tuple[PyKeePass, str | None]:
    for attempt in range(max_tries):
        pw = getpass.getpass(f"Password for {label + ' ' if label else ''}({path}): ")
        try:
            return PyKeePass(str(path), password=pw or None, keyfile=keyfile), pw
        except CredentialsError:
            print(f"  Wrong password/keyfile for {path} ({max_tries - attempt - 1} attempts left)")
    raise KeyboardInterrupt


def backup_path(path: Path) -> Path:
    """First unused name of the form X.kdbx.bak, X.kdbx.bak2, ... (never overwrites an older backup)."""
    n, bak = 1, path.with_name(path.name + ".bak")
    while bak.exists():
        n += 1
        bak = path.with_name(f"{path.name}.bak{n}")
    return bak


def choose_output(ui, default: Path, inputs) -> tuple[Path, bool]:
    """Ask for the output file until it is usable; returns (path, whether it is one of the inputs)."""
    while True:
        ans = ui.ask(f"  Output file [{default}]: ")
        path = Path(ans).expanduser() if ans else default
        if path.is_dir():
            ui.flash = f"  {path} is a directory; please enter a file name."
        elif not path.parent.is_dir():
            ui.flash = f"  The directory {path.parent} does not exist."
        elif not os.access(path.parent, os.W_OK):
            ui.flash = f"  No permission to write to {path.parent}."
        elif path.resolve() in inputs:
            if ui.ask(f"  {path} is one of the INPUT files. Overwrite it (a backup copy is made)? "
                      f"Type 'yes': ") == "yes":
                return path, True
            ui.flash = "  Not overwritten. Enter another output file (Ctrl-C quits without saving)."
        elif not path.exists() or ui.ask(f"  {path} exists. Overwrite? [y/N]: ").lower() == "y":
            return path, False
        else:
            ui.flash = "  Not overwritten. Enter another output file (Ctrl-C quits without saving)."


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="kpmerge",
        description="Interactively merge two out-of-sync KeePass 2 databases. Runs on a private terminal "
                    "screen: nothing from the databases is left in the terminal scrollback.")
    p.add_argument("a", type=Path, help="database A (e.g. computer copy) - used as base for format/settings")
    p.add_argument("b", type=Path, nargs="?", help="database B (e.g. phone copy)")
    p.add_argument("--stats", action="store_true",
                   help="only print a size breakdown (aggregate numbers, no content) of the given file(s)")
    p.add_argument("-o", "--output", type=Path, help="merged output file (default: <A>_merged.kdbx)")
    p.add_argument("--keyfile-a", type=Path, help="key file of database A")
    p.add_argument("--keyfile-b", type=Path, help="key file of database B")
    p.add_argument("--label-a", help="name for A used throughout the UI, e.g. computer (default: file name)")
    p.add_argument("--label-b", help="name for B used throughout the UI, e.g. phone (default: file name)")
    p.add_argument("--no-color", action="store_true", help="plain output (also: NO_COLOR environment variable)")
    p.add_argument("--version", action="version", version=f"kpmerge {__version__}")
    args = p.parse_args(argv)

    if args.b is None and not args.stats:
        p.error("two databases are needed for merging")
    for f in (args.a, args.b, args.keyfile_a, args.keyfile_b):
        if f is not None and not f.is_file():
            sys.exit(f"File not found: {f}")
    if args.stats:
        return stats_main([(args.a, args.keyfile_a), (args.b, args.keyfile_b)])
    if args.a.resolve() == args.b.resolve():
        p.error("both arguments are the same file")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("kpmerge must run in an interactive terminal (redirected input/output could record "
                 "database contents).")

    screen = Screen()
    session = {}
    screen.enter()
    try:
        result = run_session(args, screen, session)
    except KeyboardInterrupt:
        result = session.get("saved")
    except SystemExit:
        screen.leave()
        print(f"Interrupted. {session.get('saved', 'Nothing was written.')}")
        raise
    except Exception as e:  # show details only on the private screen
        traceback.print_exc()
        try:
            input("\nAn error occurred (details above, they will be cleared). Press Enter to exit... ")
        except (EOFError, KeyboardInterrupt):
            pass
        screen.leave()
        print(f"Error: {type(e).__name__} (details were only shown on the private screen). "
              f"{session.get('saved', 'The merge was not completed.')}")
        return 2
    screen.leave()
    if result is None:
        print("Aborted. Nothing was written.")
        return 1
    print(result)
    return 0


def run_session(args, screen: Screen, session: dict) -> str | None:
    """Interactive part, runs entirely on the private screen. Returns a content-free status line.

    session["saved"] is set to a status line as soon as the merged file exists."""
    label_a = args.label_a or args.a.stem
    label_b = args.label_b or args.b.stem
    if label_a == label_b:
        label_a, label_b = f"{label_a} (1)", f"{label_b} (2)"
    out_path = args.output or args.a.with_name(f"{args.a.stem}_merged.kdbx")
    color = not args.no_color and "NO_COLOR" not in os.environ

    print("kpmerge — running on a private screen; it is cleared when the program ends.\n")
    kp_a, pw_a = open_db(args.a, label_a, args.keyfile_a)
    kp_b, pw_b = open_db(args.b, label_b, args.keyfile_b)
    A, B = Db(kp_a, label_a, args.a), Db(kp_b, label_b, args.b)
    merger = Merger(A, B)
    merger.plan()
    ui = UI(merger, color, screen)
    s = ui.s
    ui.out(f"{label_a}: {args.a}  ({len(A.entries)} entries, {len(A.groups)} groups, KDBX {kp_a.version[0]}.{kp_a.version[1]})")
    ui.out(f"{label_b}: {args.b}  ({len(B.entries)} entries, {len(B.groups)} groups, KDBX {kp_b.version[0]}.{kp_b.version[1]})")
    ui.out(f"{merger.auto_identical} entries are identical. {len(merger.items)} difference(s) need a decision.")
    ui.out()
    ui.ask("Press Enter to start... ")
    ui.run()
    while True:
        ui.summary()
        ui.out()
        ui.out("  [w] write merged database   [e N] revisit item N   [q] quit without saving")
        ans = ui.ask("  Choice: ").lower()
        if ans == "q":
            if ui.ask("  Really quit without saving? [y/N]: ").lower() == "y":
                return None
        elif ans.startswith("e"):
            try:
                n = int(ans[1:].strip())
                it = merger.items[n - 1]
            except (ValueError, IndexError):
                ui.flash = "  Usage: e <item number>"
                continue
            ui.auto_rest = False
            ui.prompt_item(it, n, len(merger.items))
        elif ans == "w":
            break

    # credentials of output
    ui.out(f"  Credentials for the merged file: [a] same as {label_a} (default)  [b] same as {label_b}  "
           f"[n] new password")
    ans = ui.ask("  Choice [a]: ").lower() or "a"
    if ans == "b":
        kp_a.password, kp_a.keyfile = (pw_b or None), (str(args.keyfile_b) if args.keyfile_b else None)
    elif ans == "n":
        while True:
            p1 = getpass.getpass("  New password: ")
            if p1 and p1 == getpass.getpass("  Repeat new password: "):
                break
            print("  Passwords empty or not matching, try again.")
        kp_a.password, kp_a.keyfile = p1, None

    inputs = {args.a.resolve(), args.b.resolve()}
    out_path, overwrite_input = choose_output(ui, out_path, inputs)
    merger.apply()
    while True:
        try:
            note = "input files not modified"
            if overwrite_input:
                bak = backup_path(out_path)
                shutil.copy2(out_path, bak)
                note = f"the overwritten input was backed up to {bak}"
            save_db(kp_a, out_path)
            break
        except OSError as e:    # e.g. no permission, disk full: keep the decisions, ask again
            ui.flash = f"  Could not write {out_path}: {e.strerror or type(e).__name__}. Enter another output file."
            out_path, overwrite_input = choose_output(ui, out_path, inputs)
    session["saved"] = f"Merged database written to {out_path} ({len(merger.items)} decisions applied; {note})."
    # verify by re-opening
    chk = PyKeePass(str(out_path), password=kp_a.password, keyfile=kp_a.keyfile)
    n_e = len([e for e in chk.entries if not e.is_a_history_entry])
    n_g = len(chk.groups)
    for line in merger.log:
        ui.out(f"  • {line}")
    ui.out(s(f"\n  Saved {out_path}  — verified by re-opening it.", "green", "b"))
    report_compat(ui, chk, out_path)
    ui.out(s("  Entries: ", "b") + ui.counts(n_e))
    ui.out(f"  Groups:  {label_a}: {merger.n_groups_a}   {label_b}: {merger.n_groups_b}   merged: {n_g}")
    bw = offer_slim_copy(ui, out_path, chk, inputs | {out_path.resolve()})
    ui.out()
    ui.ask("  Press Enter to exit (this screen will be cleared)... ")
    return f"{session['saved']}\nEntries: {ui.counts(n_e)}" + (f"\n{bw}" if bw else "")


if __name__ == "__main__":
    sys.exit(main())
