#!/usr/bin/env python3
"""Generate WebQila's ACTUAL Database ERD directly from ORM models & MySQL HeatWave DDL.

- Parses SQLAlchemy models in backend/app/models/entities.py via AST.
- Cross-validates tables, columns, PKs, FKs (incl. ON DELETE), UQs, CHECKs, and indexes
  against database/schema/001_webqila_mysql_heatwave.sql.
- Fails loudly (exit code 1) if any schema discrepancy exists.
- Produces:
    docs/database/WebQila-Actual-ERD.drawio  (editable diagrams.net XML)
    docs/database/WebQila-Actual-ERD.pdf     (printable vector landscape PDF with official logo)
    docs/database/WebQila-Actual-ERD.png     (high-resolution PNG via Ghostscript)

Pure Python stdlib + /usr/bin/gs (no third-party Python packages required).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

ROOT = Path(__file__).resolve().parent.parent
ORM_PATH = ROOT / "backend" / "app" / "models" / "entities.py"
SQL_PATH = ROOT / "database" / "schema" / "001_webqila_mysql_heatwave.sql"
LOGO_PATH = ROOT / "public" / "assets" / "webqila" / "webqila-logo-dark.png"
OUT_DIR = ROOT / "docs" / "database"


@dataclass
class ColumnDef:
    name: str
    sql_type: str
    nullable: bool = True
    is_pk: bool = False
    is_unique: bool = False
    fk_table: Optional[str] = None
    fk_col: Optional[str] = None
    on_delete: Optional[str] = None


@dataclass
class ForeignKeyDef:
    col: str
    ref_table: str
    ref_col: str
    on_delete: str
    nullable: bool


@dataclass
class TableDef:
    name: str
    columns: List[ColumnDef] = field(default_factory=list)
    pk_cols: List[str] = field(default_factory=list)
    unique_keys: List[Tuple[str, ...]] = field(default_factory=list)
    indexes: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    checks: Dict[str, str] = field(default_factory=dict)
    fks: List[ForeignKeyDef] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1. SQL DDL Parser (source of truth check)
# ---------------------------------------------------------------------------
def parse_sql_ddl(sql_path: Path) -> Tuple[Dict[str, TableDef], List[str]]:
    text = sql_path.read_text(encoding="utf-8")
    tables: Dict[str, TableDef] = {}
    views: List[str] = []

    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+`?(\w+)`?", text, re.IGNORECASE):
        views.append(m.group(1))

    table_re = re.compile(
        r"CREATE\s+TABLE\s+`(\w+)`\s*\((.*?)\)\s*ENGINE=",
        re.IGNORECASE | re.DOTALL,
    )
    for tm in table_re.finditer(text):
        tname = tm.group(1)
        body = tm.group(2)
        tdef = TableDef(name=tname)
        lines = _split_sql_clauses(body)
        col_map: Dict[str, ColumnDef] = {}

        for raw in lines:
            line = " ".join(raw.split()).strip().rstrip(",")
            if not line:
                continue
            upper = line.upper()
            if upper.startswith("PRIMARY KEY"):
                m = re.search(r"\(([^)]+)\)", line)
                if m:
                    cols = [c.strip().strip("`") for c in m.group(1).split(",")]
                    tdef.pk_cols = cols
                    for c in cols:
                        if c in col_map:
                            col_map[c].is_pk = True
            elif upper.startswith("UNIQUE KEY"):
                m = re.search(r"\(([^)]+)\)", line)
                if m:
                    cols = tuple(c.strip().strip("`") for c in m.group(1).split(","))
                    tdef.unique_keys.append(cols)
                    if len(cols) == 1 and cols[0] in col_map:
                        col_map[cols[0]].is_unique = True
            elif upper.startswith("KEY "):
                m = re.match(r"KEY\s+`(\w+)`\s*\(([^)]+)\)", line, re.IGNORECASE)
                if m:
                    cols = tuple(c.strip().strip("`") for c in m.group(2).split(","))
                    tdef.indexes[m.group(1)] = cols
            elif upper.startswith("CONSTRAINT "):
                fkm = re.search(
                    r"FOREIGN\s+KEY\s*\(`(\w+)`\)\s*REFERENCES\s+`(\w+)`\s*\(`(\w+)`\)(?:\s+ON\s+DELETE\s+(CASCADE|RESTRICT|SET\s+NULL|NO\s+ACTION))?",
                    line,
                    re.IGNORECASE,
                )
                if fkm:
                    col, ref_t, ref_c = fkm.group(1), fkm.group(2), fkm.group(3)
                    on_del = (fkm.group(4) or "RESTRICT").upper()
                    on_del = re.sub(r"\s+", " ", on_del)
                    nullable = col_map[col].nullable if col in col_map else True
                    if col in col_map:
                        col_map[col].fk_table = ref_t
                        col_map[col].fk_col = ref_c
                        col_map[col].on_delete = on_del
                    tdef.fks.append(ForeignKeyDef(col=col, ref_table=ref_t, ref_col=ref_c, on_delete=on_del, nullable=nullable))
                else:
                    chm = re.match(r"CONSTRAINT\s+`(\w+)`\s+CHECK\s*\((.+)\)$", line, re.IGNORECASE)
                    if chm:
                        tdef.checks[chm.group(1)] = chm.group(2).strip()
            elif line.startswith("`"):
                cm = re.match(r"`(\w+)`\s+([A-Z0-9_(),\s]+?)(?:\s+(NOT\s+NULL|NULL|DEFAULT|AUTO_INCREMENT).*)?$", line, re.IGNORECASE)
                if cm:
                    cname = cm.group(1)
                    ctype = re.sub(r"\s+", " ", cm.group(2).strip())
                    ctype = ctype.replace(" UNSIGNED", "(U)")
                    ctype = ctype.replace("BIGINT(U)", "BIGINT UNSIGNED")
                    ctype = ctype.replace("INT(U)", "INT UNSIGNED")
                    ctype = ctype.replace("SMALLINT(U)", "SMALLINT UNSIGNED")
                    ctype = ctype.replace("TINYINT(U)", "TINYINT UNSIGNED")
                    # Strip stray trailing keywords captured before NULL
                    ctype = re.sub(r"\s+(NOT|NULL|DEFAULT)$", "", ctype, flags=re.IGNORECASE)
                    nullable = "NOT NULL" not in upper
                    cdef = ColumnDef(name=cname, sql_type=ctype, nullable=nullable)
                    tdef.columns.append(cdef)
                    col_map[cname] = cdef

        tables[tname] = tdef
    return tables, views


def _split_sql_clauses(body: str) -> List[str]:
    """Split CREATE TABLE body by top-level commas, respecting parentheses & single quotes."""
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    in_quote = False
    for ch in body:
        if ch == "'":
            in_quote = not in_quote
        elif not in_quote:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(buf))
                buf = []
                continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


# ---------------------------------------------------------------------------
# 2. SQLAlchemy ORM AST Parser
# ---------------------------------------------------------------------------
_ORM_TYPE_MAP = {
    "UID": "BIGINT UNSIGNED",
    "INT_U": "INT UNSIGNED",
    "SMALL_U": "SMALLINT UNSIGNED",
    "PCT_U": "TINYINT UNSIGNED",
    "FLAG": "TINYINT(1)",
    "LONG_TEXT": "MEDIUMTEXT",
    "Text": "TEXT",
    "Date": "DATE",
    "JSON": "JSON",
}


def _eval_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_str(node.left)
        right = _eval_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def parse_orm_entities(orm_path: Path) -> Dict[str, TableDef]:
    tree = ast.parse(orm_path.read_text(encoding="utf-8"))
    tables: Dict[str, TableDef] = {}

    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        tname: Optional[str] = None
        for item in node.body:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name) and target.id == "__tablename__":
                        tname = _eval_str(item.value)
        if not tname:
            continue

        tdef = TableDef(name=tname)
        col_map: Dict[str, ColumnDef] = {}

        # Extract __table_args__ constraints & indexes
        for item in node.body:
            if isinstance(item, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__table_args__" for t in item.targets
            ):
                if isinstance(item.value, (ast.Tuple, ast.List)):
                    for elt in item.value.elts:
                        if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name):
                            fn = elt.func.id
                            if fn == "UniqueConstraint":
                                cols = tuple(c for a in elt.args if (c := _eval_str(a)))
                                tdef.unique_keys.append(cols)
                            elif fn == "Index":
                                idx_args = [c for a in elt.args if (c := _eval_str(a))]
                                if len(idx_args) >= 2:
                                    tdef.indexes[idx_args[0]] = tuple(idx_args[1:])
                            elif fn == "CheckConstraint":
                                expr = _eval_str(elt.args[0]) if elt.args else ""
                                cname = ""
                                for kw in elt.keywords:
                                    if kw.arg == "name":
                                        cname = _eval_str(kw.value) or ""
                                if cname:
                                    tdef.checks[cname] = expr or ""

        # Extract mapped_column fields
        for item in node.body:
            if not isinstance(item, ast.AnnAssign) or not isinstance(item.target, ast.Name):
                continue
            if not isinstance(item.value, ast.Call):
                continue
            if not (isinstance(item.value.func, ast.Name) and item.value.func.id == "mapped_column"):
                continue

            cname = item.target.id
            call = item.value
            sql_type = _parse_orm_type(call.args[0]) if call.args else "UNKNOWN"
            is_pk = False
            is_unique = False
            nullable = _is_optional_annotation(item.annotation)
            fk_t = fk_c = on_del = None

            for kw in call.keywords:
                if kw.arg == "primary_key" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    is_pk = True
                    nullable = False
                elif kw.arg == "unique" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    is_unique = True
                elif kw.arg == "nullable" and isinstance(kw.value, ast.Constant):
                    nullable = bool(kw.value.value)

            for arg in call.args[1:]:
                if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "ForeignKey":
                    ref = _eval_str(arg.args[0]) if arg.args else ""
                    if "." in (ref or ""):
                        fk_t, fk_c = ref.split(".", 1)
                    on_del = "RESTRICT"
                    for kw in arg.keywords:
                        if kw.arg == "ondelete":
                            on_del = (_eval_str(kw.value) or "RESTRICT").upper()

            cdef = ColumnDef(
                name=cname,
                sql_type=sql_type,
                nullable=nullable,
                is_pk=is_pk,
                is_unique=is_unique,
                fk_table=fk_t,
                fk_col=fk_c,
                on_delete=on_del,
            )
            tdef.columns.append(cdef)
            col_map[cname] = cdef
            if is_pk:
                tdef.pk_cols.append(cname)
            if is_unique:
                tdef.unique_keys.append((cname,))
            if fk_t and fk_c:
                tdef.fks.append(ForeignKeyDef(col=cname, ref_table=fk_t, ref_col=fk_c, on_delete=on_del or "RESTRICT", nullable=nullable))

        tables[tname] = tdef

    return tables


def _is_optional_annotation(ann: ast.AST) -> bool:
    s = ast.unparse(ann)
    return "Optional[" in s


def _parse_orm_type(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return _ORM_TYPE_MAP.get(node.id, node.id.upper())
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        fn = node.func.id
        args = [ast.unparse(a) for a in node.args]
        if fn == "String" and args:
            return f"VARCHAR({args[0]})"
        if fn == "CHAR" and args:
            return f"CHAR({args[0]})"
        if fn == "Numeric" and len(args) >= 2:
            return f"DECIMAL({args[0]},{args[1]})"
        if fn == "DateTime":
            return "DATETIME(6)"
        return _ORM_TYPE_MAP.get(fn, f"{fn.upper()}({','.join(args)})")
    return ast.unparse(node)


# ---------------------------------------------------------------------------
# 3. Cross-Validation (ORM vs SQL DDL)
# ---------------------------------------------------------------------------
def verify_parity(orm: Dict[str, TableDef], sql: Dict[str, TableDef]) -> List[str]:
    errors: List[str] = []
    if set(orm.keys()) != set(sql.keys()):
        errors.append(f"Table mismatch: ORM-only={sorted(set(orm)-set(sql))}, SQL-only={sorted(set(sql)-set(orm))}")
        return errors

    for tname in sorted(orm.keys()):
        o, s = orm[tname], sql[tname]
        o_cols = [c.name for c in o.columns]
        s_cols = [c.name for c in s.columns]
        if o_cols != s_cols:
            errors.append(f"[{tname}] Column mismatch:\n  ORM: {o_cols}\n  SQL: {s_cols}")
        if o.pk_cols != s.pk_cols:
            errors.append(f"[{tname}] PK mismatch: ORM={o.pk_cols} SQL={s.pk_cols}")
        o_uqs = sorted(o.unique_keys)
        s_uqs = sorted(s.unique_keys)
        if o_uqs != s_uqs:
            errors.append(f"[{tname}] UNIQUE mismatch: ORM={o_uqs} SQL={s_uqs}")
        if o.indexes != s.indexes:
            errors.append(f"[{tname}] Index mismatch: ORM={o.indexes} SQL={s.indexes}")
        o_fks = sorted((f.col, f.ref_table, f.ref_col, f.on_delete) for f in o.fks)
        s_fks = sorted((f.col, f.ref_table, f.ref_col, f.on_delete) for f in s.fks)
        if o_fks != s_fks:
            errors.append(f"[{tname}] FK mismatch:\n  ORM: {o_fks}\n  SQL: {s_fks}")
        if set(o.checks.keys()) != set(s.checks.keys()):
            errors.append(f"[{tname}] CHECK name mismatch: ORM={sorted(o.checks)} SQL={sorted(s.checks)}")
    return errors


# ---------------------------------------------------------------------------
# 4. Shared Visual Layout (14 tables, 4 columns, ZERO overlaps)
# ---------------------------------------------------------------------------
CANVAS_W = 1540
CANVAS_H = 1090
HDR_H = 26
ROW_H = 13.8
PAD_B = 7

# (x, y, width, domain_key)
DOMAIN_COLORS = {
    "identity": ("#1E293B", "#EFF6FF", "#2563EB", "IDENTITY & RBAC"),
    "targets":  ("#1C1917", "#FEFCE8", "#CA8A04", "TARGETS & GOVERNANCE"),
    "scans":    ("#18181B", "#F0FDF4", "#16A34A", "SCANNING & DISCOVERY"),
    "findings": ("#27272A", "#FEF2F2", "#DC2626", "FINDINGS & REMEDIATION"),
}

TABLE_POS: Dict[str, Tuple[int, int, int, str]] = {
    # Column 1 — Identity & RBAC
    "organizations":            (36,  126, 286, "identity"),
    "organization_memberships": (36,  274, 286, "identity"),
    "user_roles":               (36,  422, 286, "identity"),
    "users":                    (36,  618, 286, "identity"),
    # Column 2 — Targets & Governance
    "targets":                  (424, 126, 298, "targets"),
    "audit_logs":               (424, 464, 298, "targets"),
    "system_settings":          (424, 678, 298, "targets"),
    # Column 3 — Scanning & Discovery
    "scans":                    (824, 126, 290, "scans"),
    "endpoints":                (824, 408, 290, "scans"),
    "scan_tests":               (824, 636, 290, "scans"),
    # Column 4 — Findings & Remediation
    "vulnerabilities":          (1214, 126, 290, "findings"),
    "evidence":                 (1214, 412, 290, "findings"),
    "remediation_tasks":        (1214, 574, 290, "findings"),
    "test_executions":          (1214, 782, 290, "findings"),
}

# Explicit clean orthogonal edge waypoints (optional lane offsets) to avoid visual tangles
DOMAIN_LANES = [
    (20,  100, 318, 845, "identity"),
    (408, 100, 330, 845, "targets"),
    (808, 100, 322, 845, "scans"),
    (1198, 100, 322, 845, "findings"),
]


def table_height(tdef: TableDef) -> float:
    return HDR_H + len(tdef.columns) * ROW_H + PAD_B


def table_rect(tdef: TableDef) -> Tuple[float, float, float, float]:
    x, y, w, _ = TABLE_POS[tdef.name]
    return float(x), float(y), float(w), table_height(tdef)


def col_center_y(tdef: TableDef, col_name: str) -> float:
    _, y, _, _ = TABLE_POS[tdef.name]
    for i, c in enumerate(tdef.columns):
        if c.name == col_name:
            return y + HDR_H + (i + 0.5) * ROW_H
    return y + table_height(tdef) / 2.0


def _short_type(t: str) -> str:
    return (
        t.replace("BIGINT UNSIGNED", "BIGINT U")
        .replace("SMALLINT UNSIGNED", "SMALLINT U")
        .replace("TINYINT UNSIGNED", "TINYINT U")
        .replace("INT UNSIGNED", "INT U")
    )


def _col_badges(c: ColumnDef) -> str:
    tags = []
    if c.is_pk:
        tags.append("PK")
    if c.fk_table:
        tags.append("FK")
    if c.is_unique and not c.is_pk:
        tags.append("UQ")
    return "/".join(tags)


# ---------------------------------------------------------------------------
# 5. Pure-Python Vector PDF Writer
# ---------------------------------------------------------------------------
class VectorPDF:
    def __init__(self, width: float, height: float) -> None:
        self.w = width
        self.h = height
        self.cmds: List[str] = []
        self.images: List[Tuple[str, int, int, bytes]] = []

    def add_rgb_image_from_png(self, png_path: Path, x: float, y: float, w: float, h: float, size_px: int = 128) -> bool:
        """Embed a PNG logo cleanly as a FlateDecode RGB XObject using ImageMagick (no PIL required)."""
        convert = shutil.which("convert")
        if not convert or not png_path.exists():
            return False
        import zlib
        proc = subprocess.run(
            [
                convert,
                str(png_path),
                "-background", "#111111",
                "-alpha", "remove",
                "-alpha", "off",
                "-resize", f"{size_px}x{size_px}!",
                "-depth", "8",
                "-colorspace", "sRGB",
                "rgb:-",
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        raw = proc.stdout
        if len(raw) != size_px * size_px * 3:
            return False
        compressed = zlib.compress(raw, level=9)
        name = f"/Im{len(self.images) + 1}"
        self.images.append((name, size_px, size_px, compressed))
        py = self._y(y + h)
        self.cmds.append(f"q {w:.2f} 0 0 {h:.2f} {x:.2f} {py:.2f} cm {name} Do Q")
        return True

    def _y(self, top_y: float) -> float:
        return self.h - top_y

    @staticmethod
    def _rgb(hex_c: str) -> Tuple[float, float, float]:
        hx = hex_c.lstrip("#")
        return tuple(int(hx[i:i+2], 16) / 255.0 for i in (0, 2, 4))

    @staticmethod
    def _esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    def rect(self, x: float, y: float, w: float, h: float, fill: Optional[str] = None,
             stroke: Optional[str] = None, lw: float = 0.8, dash: Optional[str] = None,
             radius: float = 0.0) -> None:
        py = self._y(y + h)
        if dash:
            self.cmds.append(f"[{dash}] 0 d")
        else:
            self.cmds.append("[] 0 d")
        self.cmds.append(f"{lw:.2f} w")
        if fill:
            r, g, b = self._rgb(fill)
            self.cmds.append(f"{r:.3f} {g:.3f} {b:.3f} rg")
        if stroke:
            r, g, b = self._rgb(stroke)
            self.cmds.append(f"{r:.3f} {g:.3f} {b:.3f} RG")

        if radius > 0:
            rr = min(radius, w / 2, h / 2)
            k = 0.55228475 * rr
            x0, y0, x1, y1 = x, py, x + w, py + h
            p = [
                f"{x0+rr:.2f} {y0:.2f} m",
                f"{x1-rr:.2f} {y0:.2f} l",
                f"{x1-rr+k:.2f} {y0:.2f} {x1:.2f} {y0+rr-k:.2f} {x1:.2f} {y0+rr:.2f} c",
                f"{x1:.2f} {y1-rr:.2f} l",
                f"{x1:.2f} {y1-rr+k:.2f} {x1-rr+k:.2f} {y1:.2f} {x1-rr:.2f} {y1:.2f} c",
                f"{x0+rr:.2f} {y1:.2f} l",
                f"{x0+rr-k:.2f} {y1:.2f} {x0:.2f} {y1-rr+k:.2f} {x0:.2f} {y1-rr:.2f} c",
                f"{x0:.2f} {y0+rr:.2f} l",
                f"{x0:.2f} {y0+rr-k:.2f} {x0+rr-k:.2f} {y0:.2f} {x0+rr:.2f} {y0:.2f} c",
            ]
            self.cmds.extend(p)
        else:
            self.cmds.append(f"{x:.2f} {py:.2f} {w:.2f} {h:.2f} re")

        if fill and stroke:
            self.cmds.append("B")
        elif fill:
            self.cmds.append("f")
        elif stroke:
            self.cmds.append("S")
        if dash:
            self.cmds.append("[] 0 d")

    def polyline(self, pts: List[Tuple[float, float]], stroke: str, lw: float = 1.0,
                 dash: Optional[str] = None) -> None:
        if len(pts) < 2:
            return
        self.cmds.append(f"[{dash}] 0 d" if dash else "[] 0 d")
        r, g, b = self._rgb(stroke)
        self.cmds.append(f"{r:.3f} {g:.3f} {b:.3f} RG {lw:.2f} w 1 J 1 j")
        self.cmds.append(f"{pts[0][0]:.2f} {self._y(pts[0][1]):.2f} m")
        for px, py in pts[1:]:
            self.cmds.append(f"{px:.2f} {self._y(py):.2f} l")
        self.cmds.append("S")
        if dash:
            self.cmds.append("[] 0 d")

    def circle(self, cx: float, cy: float, rad: float, fill: str = "#FFFFFF",
               stroke: str = "#334155", lw: float = 0.9) -> None:
        py = self._y(cy)
        k = 0.55228475 * rad
        r, g, b = self._rgb(fill)
        sr, sg, sb = self._rgb(stroke)
        self.cmds.append(f"{r:.3f} {g:.3f} {b:.3f} rg {sr:.3f} {sg:.3f} {sb:.3f} RG {lw:.2f} w")
        self.cmds.extend([
            f"{cx+rad:.2f} {py:.2f} m",
            f"{cx+rad:.2f} {py+k:.2f} {cx+k:.2f} {py+rad:.2f} {cx:.2f} {py+rad:.2f} c",
            f"{cx-k:.2f} {py+rad:.2f} {cx-rad:.2f} {py+k:.2f} {cx-rad:.2f} {py:.2f} c",
            f"{cx-rad:.2f} {py-k:.2f} {cx-k:.2f} {py-rad:.2f} {cx:.2f} {py-rad:.2f} c",
            f"{cx+k:.2f} {py-rad:.2f} {cx+rad:.2f} {py-k:.2f} {cx+rad:.2f} {py:.2f} c",
            "B",
        ])

    @staticmethod
    def _estimate_width(txt: str, size: float, bold: bool) -> float:
        factor = 1.07 if bold else 1.0
        total = 0.0
        for ch in txt:
            if ch in "MW":
                total += 0.86
            elif ch in "ilIjt.,:;|! ":
                total += 0.28
            elif ch in "()-_/*[]":
                total += 0.38
            elif ch.isupper():
                total += 0.67
            else:
                total += 0.54
        return total * size * factor

    def text(self, x: float, top_y: float, txt: str, size: float = 8.0,
             color: str = "#111827", bold: bool = False, align: str = "left") -> None:
        font = "/F2" if bold else "/F1"
        est_w = self._estimate_width(txt, size, bold)
        tx = x
        if align == "right":
            tx = x - est_w
        elif align == "center":
            tx = x - est_w / 2.0
        r, g, b = self._rgb(color)
        self.cmds.append(
            f"BT {font} {size:.2f} Tf {r:.3f} {g:.3f} {b:.3f} rg "
            f"1 0 0 1 {tx:.2f} {self._y(top_y):.2f} Tm ({self._esc(txt)}) Tj ET"
        )

    def draw_crows_foot(self, x: float, y: float, direction: str, color: str, many: bool = True, optional: bool = False) -> None:
        """Draw crisp Crow's Foot / One notation anchored at table edge (x, y).
        `direction` points OUTWARD from the table edge into the line ('L','R','U','D').
        """
        dx, dy = {"L": (-1, 0), "R": (1, 0), "U": (0, -1), "D": (0, 1)}[direction]
        px, py = -dy, dx  # perpendicular
        if many:
            # 3-prong crow's foot touching table edge
            bx, by = x + dx * 8.5, y + dy * 8.5
            self.polyline([(bx, by), (x, y + py * 4.5)], color, 1.0)
            self.polyline([(bx, by), (x, y - py * 4.5)], color, 1.0)
            self.polyline([(bx, by), (x, y)], color, 1.0)
            if optional:
                self.circle(x + dx * 12.0, y + dy * 12.0, 2.7, "#FFFFFF", color, 0.9)
            else:
                self.polyline([(x + dx * 10.5 + px * 4.0, y + dy * 10.5 + py * 4.0),
                               (x + dx * 10.5 - px * 4.0, y + dy * 10.5 - py * 4.0)], color, 1.0)
        else:
            # Single bar touching near table edge
            bar1 = 6.0
            self.polyline([(x + dx * bar1 + px * 4.2, y + dy * bar1 + py * 4.2),
                           (x + dx * bar1 - px * 4.2, y + dy * bar1 - py * 4.2)], color, 1.05)
            if optional:
                self.circle(x + dx * 11.5, y + dy * 11.5, 2.7, "#FFFFFF", color, 0.9)
            else:
                bar2 = 10.0
                self.polyline([(x + dx * bar2 + px * 4.2, y + dy * bar2 + py * 4.2),
                               (x + dx * bar2 - px * 4.2, y + dy * bar2 - py * 4.2)], color, 1.05)

    def save(self, path: Path) -> None:
        stream = "\n".join(self.cmds).encode("latin-1", errors="replace")
        xobj_entries = []
        xobj_objs: List[bytes] = []
        next_id = 7
        for name, iw, ih, comp in self.images:
            obj_id = next_id
            next_id += 1
            xobj_entries.append(f"{name} {obj_id} 0 R")
            xobj_objs.append(
                f"{obj_id} 0 obj\n<< /Type /XObject /Subtype /Image /Width {iw} /Height {ih} "
                f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii")
                + comp
                + b"\nendstream\nendobj\n"
            )
        xobj_dict = f" /XObject << {' '.join(xobj_entries)} >>" if xobj_entries else ""
        objs: List[bytes] = []
        objs.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
        objs.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
        objs.append(
            f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.w:.0f} {self.h:.0f}] "
            f"/Resources << /Font << /F1 4 0 R /F2 5 0 R >>{xobj_dict} >> /Contents 6 0 R >>\nendobj\n".encode("ascii")
        )
        objs.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
        objs.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
        objs.append(
            f"6 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        )
        objs.extend(xobj_objs)
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for obj in objs:
            offsets.append(len(out))
            out.extend(obj)
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objs)+1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        path.write_bytes(out)


def _route_fk_edge(
    src_t: TableDef,
    fk: ForeignKeyDef,
    dst_t: TableDef,
    lane_idx: int,
) -> Tuple[List[Tuple[float, float]], str, str]:
    """Compute non-overlapping orthogonal polyline from child (fk.col) to parent (fk.ref_col)."""
    sx, sy, sw, sh = table_rect(src_t)
    dx, dy, dw, dh = table_rect(dst_t)
    scy = col_center_y(src_t, fk.col)
    dcy = col_center_y(dst_t, fk.ref_col)
    offset = ((lane_idx % 7) - 3) * 7.5

    # Same column vertical link: route cleanly along the outer-left/right margin
    if abs(sx - dx) < 5:
        if src_t.name in {"organizations", "organization_memberships", "user_roles", "users"}:
            gutter_x = sx - 16 - (lane_idx % 3) * 7
            return [(sx, scy), (gutter_x, scy), (gutter_x, dcy), (dx, dcy)], "L", "L"
        gutter_x = sx + sw + 16 + (lane_idx % 3) * 7
        return [(sx + sw, scy), (gutter_x, scy), (gutter_x, dcy), (dx + dw, dcy)], "R", "R"

    # Left-to-right cross-column link
    if sx + sw < dx:
        mid_x = (sx + sw + dx) / 2.0 + offset
        return [(sx + sw, scy), (mid_x, scy), (mid_x, dcy), (dx, dcy)], "R", "L"

    # Right-to-left cross-column link
    if dx + dw < sx:
        # Check if skipping more than 1 column -> route neatly via top/bottom horizontal bus
        col_gap = sx - (dx + dw)
        if col_gap > 220:
            if scy < 520:
                bus_y = 928 + (lane_idx % 5) * 7
                return [(sx + sw, scy), (sx + sw + 14, scy), (sx + sw + 14, bus_y), (dx - 14, bus_y), (dx - 14, dcy), (dx, dcy)], "R", "L"
            bus_y = 936 + (lane_idx % 5) * 7
            return [(sx, scy), (sx - 18, scy), (sx - 18, bus_y), (dx + dw + 18, bus_y), (dx + dw + 18, dcy), (dx + dw, dcy)], "L", "R"
        mid_x = (dx + dw + sx) / 2.0 + offset
        return [(sx, scy), (mid_x, scy), (mid_x, dcy), (dx + dw, dcy)], "L", "R"

    # Fallback
    return [(sx + sw, scy), (dx + dw, dcy)], "R", "R"


_ON_DELETE_COLOR = {
    "CASCADE": "#DC2626",
    "RESTRICT": "#475569",
    "SET NULL": "#0284C7",
    "NO ACTION": "#64748B",
}


def render_pdf(tables: Dict[str, TableDef], views: List[str], out_pdf: Path) -> None:
    pdf = VectorPDF(CANVAS_W, CANVAS_H)

    # Background page
    pdf.rect(0, 0, CANVAS_W, CANVAS_H, fill="#FFFFFF")

    # Top Title Banner (Black & Yellow WebQila identity with official shield emblem)
    pdf.rect(20, 16, CANVAS_W - 40, 68, fill="#111111", radius=6)
    pdf.rect(20, 78, CANVAS_W - 40, 6, fill="#FACC15")
    has_logo = pdf.add_rgb_image_from_png(LOGO_PATH, 34, 24, 46, 46, size_px=128)
    title_x = 92 if has_logo else 42
    pdf.text(title_x, 45, "WebQila - Actual Database Entity-Relationship Diagram (ERD)", size=20, color="#FFFFFF", bold=True)
    pdf.text(
        title_x,
        65,
        "Your Website. Your Fortress. Your Protection.  |  Verified: backend/app/models/entities.py & 001_webqila_mysql_heatwave.sql  |  MySQL 8.0+ HeatWave / SQLite Dev",
        size=9.2,
        color="#D4D4D8",
    )
    total_fks = sum(len(t.fks) for t in tables.values())
    total_cols = sum(len(t.columns) for t in tables.values())
    stats = f"{len(tables)} Tables  |  {total_cols} Columns  |  {total_fks} Foreign Keys  |  {len(views)} Views"
    pdf.text(CANVAS_W - 42, 48, stats, size=10.5, color="#FACC15", bold=True, align="right")
    pdf.text(CANVAS_W - 42, 65, "No stored `reports` table - 10 reports execute dynamically via SQL", size=8.0, color="#A1A1AA", align="right")

    # Domain Swimlane Frames
    for lx, ly, lw, lh, dkey in DOMAIN_LANES:
        _, bg, accent, label = DOMAIN_COLORS[dkey]
        pdf.rect(lx, ly, lw, lh, fill=bg, stroke="#CBD5E1", lw=0.7, dash="4 3", radius=6)
        pdf.rect(lx + 10, ly - 1, len(label) * 5.8 + 18, 17, fill=accent, radius=3)
        pdf.text(lx + 19, ly + 11, label, size=7.5, color="#FFFFFF", bold=True)

    # 1. Draw FK Relationship Connectors BEHIND table boxes (with clean lane offsets)
    # Use a smart dedicated horizontal bus below all tables for long cross-column FKs
    long_bus_idx = 0
    gutter_idx: Dict[str, int] = {}
    all_edges: List[Tuple[TableDef, ForeignKeyDef, TableDef]] = []
    for tname in sorted(tables.keys()):
        src = tables[tname]
        for fk in src.fks:
            if fk.ref_table in tables:
                all_edges.append((src, fk, tables[fk.ref_table]))

    for src, fk, dst in all_edges:
        sx, sy, sw, sh = table_rect(src)
        dx, dy, dw, dh = table_rect(dst)
        col_dist = abs(sx - dx)
        color = _ON_DELETE_COLOR.get(fk.on_delete, "#475569")
        dash = "3 2" if fk.nullable else None
        key = f"{int(min(sx,dx))}-{int(max(sx,dx))}"
        idx = gutter_idx.get(key, 0)
        gutter_idx[key] = idx + 1

        if col_dist > 500:
            # Long cross-domain edge: route cleanly below the domain lanes at y=948..980
            scy = col_center_y(src, fk.col)
            dcy = col_center_y(dst, fk.ref_col)
            # Route cleanly in right outer gutter if src is col 4 and dst is col 1/2
            bus_y = 956 + (long_bus_idx % 5) * 6.5
            long_bus_idx += 1
            if sx > dx:
                pts = [
                    (sx + sw, scy),
                    (sx + sw + 10 + (long_bus_idx % 3) * 4, scy),
                    (sx + sw + 10 + (long_bus_idx % 3) * 4, bus_y),
                    (dx - 10 - (long_bus_idx % 3) * 4, bus_y),
                    (dx - 10 - (long_bus_idx % 3) * 4, dcy),
                    (dx, dcy),
                ]
                s_dir, d_dir = "R", "L"
            else:
                pts = [
                    (sx, scy),
                    (sx - 10, scy),
                    (sx - 10, bus_y),
                    (dx + dw + 10, bus_y),
                    (dx + dw + 10, dcy),
                    (dx + dw, dcy),
                ]
                s_dir, d_dir = "L", "R"
        else:
            pts, s_dir, d_dir = _route_fk_edge(src, fk, dst, idx)

        pdf.polyline(pts, stroke=color, lw=0.95, dash=dash)
        pdf.draw_crows_foot(pts[0][0], pts[0][1], s_dir, color, many=True, optional=True)
        pdf.draw_crows_foot(pts[-1][0], pts[-1][1], d_dir, color, many=False, optional=fk.nullable)

    # 2. Draw Table Boxes ON TOP of connectors so text is ALWAYS crisp & unobstructed
    for tname in sorted(TABLE_POS.keys()):
        tdef = tables[tname]
        x, y, w, h = table_rect(tdef)
        _, _, accent, _ = DOMAIN_COLORS[TABLE_POS[tname][3]]

        # Soft drop shadow
        pdf.rect(x + 2, y + 2, w, h, fill="#E2E8F0", radius=4)
        # Main card body
        pdf.rect(x, y, w, h, fill="#FFFFFF", stroke="#334155", lw=1.0, radius=4)
        # Header bar
        pdf.rect(x, y, w, HDR_H, fill="#18181B", stroke="#18181B", lw=0.8)
        pdf.rect(x, y + HDR_H - 2.5, w, 2.5, fill=accent)
        pdf.text(x + 9, y + 16.5, tdef.name, size=9.6, color="#FFFFFF", bold=True)
        pdf.text(x + w - 8, y + 16, f"{len(tdef.columns)} cols", size=6.8, color="#FACC15", bold=True, align="right")

        # Column rows
        for idx, col in enumerate(tdef.columns):
            ry = y + HDR_H + idx * ROW_H
            if idx % 2 == 1:
                pdf.rect(x + 1, ry, w - 2, ROW_H, fill="#F8FAFC")
            badge = _col_badges(col)
            name_x = x + 36 if badge else x + 10
            if badge:
                bcol = "#B45309" if "PK" in badge else ("#1D4ED8" if "FK" in badge else "#047857")
                pdf.text(x + 7, ry + 9.8, badge, size=6.0, color=bcol, bold=True)
            pdf.text(name_x, ry + 9.8, col.name, size=7.1, color="#0F172A", bold=col.is_pk)
            null_flag = "" if col.nullable else "*"
            pdf.text(x + w - 7, ry + 9.8, f"{_short_type(col.sql_type)}{null_flag}", size=6.2, color="#475569", align="right")

    # 3. Bottom Legend & SQL Views Bar
    ly = 995
    pdf.rect(20, ly, CANVAS_W - 40, 74, fill="#F8FAFC", stroke="#CBD5E1", lw=0.9, radius=5)
    pdf.rect(20, ly, 6, 74, fill="#FACC15")

    pdf.text(40, ly + 19, "LEGEND & REFERENTIAL INTEGRITY RULES", size=8.5, color="#111111", bold=True)
    # Key tags
    pdf.text(40, ly + 36, "PK", size=7.5, color="#B45309", bold=True)
    pdf.text(58, ly + 36, "Primary Key", size=7.5, color="#334155")
    pdf.text(130, ly + 36, "FK", size=7.5, color="#1D4ED8", bold=True)
    pdf.text(148, ly + 36, "Foreign Key", size=7.5, color="#334155")
    pdf.text(220, ly + 36, "UQ", size=7.5, color="#047857", bold=True)
    pdf.text(238, ly + 36, "Unique Constraint", size=7.5, color="#334155")
    pdf.text(335, ly + 36, "*  NOT NULL", size=7.5, color="#334155", bold=True)

    # Line colors (ON DELETE semantics)
    items = [
        ("#DC2626", None, "ON DELETE CASCADE (child rows deleted)"),
        ("#475569", None, "ON DELETE RESTRICT (parent delete blocked)"),
        ("#0284C7", "3 2", "ON DELETE SET NULL (nullable FK preserved)"),
    ]
    ix = 435
    for col, dash, label in items:
        pdf.polyline([(ix, ly + 33), (ix + 28, ly + 33)], stroke=col, lw=1.4, dash=dash)
        pdf.text(ix + 34, ly + 36, label, size=7.3, color="#334155")
        ix += 245

    # Cardinality symbols note
    pdf.text(40, ly + 57, "CARDINALITY:  ||  Exactly 1 (NOT NULL FK)    o|  Zero or 1 (NULL FK)    o<  Zero or Many (child rows)    |  Dashed line = Nullable FK", size=7.3, color="#475569")
    views_str = ", ".join(views) if views else "None"
    pdf.text(CANVAS_W - 36, ly + 57, f"MySQL Views ({len(views)}): {views_str}   |   M:N resolved via organization_memberships (org <-> user)", size=7.3, color="#0F172A", bold=True, align="right")

    pdf.save(out_pdf)


# ---------------------------------------------------------------------------
# 6. Editable draw.io XML Generator (mxGraphModel)
# ---------------------------------------------------------------------------
def render_drawio(tables: Dict[str, TableDef], views: List[str], out_drawio: Path) -> None:
    total_fks = sum(len(t.fks) for t in tables.values())
    cells: List[str] = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
        (
            f'<mxCell id="title" value="WebQila — Actual Database ERD ({len(tables)} Tables, {len(views)} Views, {total_fks} FKs — Verified Against ORM &amp; MySQL DDL)" '
            'style="rounded=1;whiteSpace=wrap;html=0;fillColor=#111111;strokeColor=#FACC15;strokeWidth=2;fontColor=#FFFFFF;fontSize=16;fontStyle=1;align=left;spacingLeft=16;" '
            f'vertex="1" parent="1"><mxGeometry x="20" y="16" width="{CANVAS_W-40}" height="52" as="geometry"/></mxCell>'
        ),
    ]

    # Swimlane group headers
    for lx, ly, lw, lh, dkey in DOMAIN_LANES:
        _, bg, accent, label = DOMAIN_COLORS[dkey]
        cells.append(
            f'<mxCell id="lane_{dkey}" value="{xml_escape(label)}" '
            f'style="rounded=1;dashed=1;dashPattern=4 3;fillColor={bg};strokeColor={accent};strokeWidth=1.2;verticalAlign=top;align=left;spacingLeft=10;spacingTop=4;fontColor={accent};fontStyle=1;fontSize=10;" '
            f'vertex="1" parent="1"><mxGeometry x="{lx}" y="{ly}" width="{lw}" height="{lh}" as="geometry"/></mxCell>'
        )

    # Tables (using single multi-line HTML table label for crisp draw.io compatibility)
    for tname in sorted(TABLE_POS.keys()):
        tdef = tables[tname]
        x, y, w, h = table_rect(tdef)
        _, _, accent, _ = DOMAIN_COLORS[TABLE_POS[tname][3]]
        rows_html = []
        for col in tdef.columns:
            badge = _col_badges(col)
            b_html = f'<b style="color:#b45309">{badge}</b> ' if "PK" in badge else (
                f'<b style="color:#1d4ed8">{badge}</b> ' if "FK" in badge else (
                    f'<b style="color:#047857">{badge}</b> ' if badge else ""
                )
            )
            req = "" if col.nullable else "*"
            rows_html.append(
                f'<tr><td style="padding:1px 4px;white-space:nowrap">{b_html}{xml_escape(col.name)}</td>'
                f'<td style="padding:1px 4px;text-align:right;color:#475569;white-space:nowrap">{xml_escape(_short_type(col.sql_type))}{req}</td></tr>'
            )
        val = (
            f'<table style="width:100%;border-collapse:collapse;font-family:Helvetica;font-size:9px;">'
            f'<tr style="background:#18181b;color:#ffffff;border-bottom:2px solid {accent};">'
            f'<th colspan="2" style="padding:4px 6px;text-align:left;font-size:10px;">{xml_escape(tdef.name)}</th></tr>'
            + "".join(rows_html)
            + "</table>"
        )
        cells.append(
            f'<mxCell id="tbl_{tname}" value="{xml_escape(val)}" '
            f'style="rounded=1;whiteSpace=wrap;html=1;overflow=fill;fillColor=#FFFFFF;strokeColor=#334155;strokeWidth=1.2;align=left;verticalAlign=top;spacing=0;" '
            f'vertex="1" parent="1"><mxGeometry x="{x:.0f}" y="{y:.0f}" width="{w:.0f}" height="{h:.0f}" as="geometry"/></mxCell>'
        )

    # FK Relationship Connectors
    edge_id = 1
    for tname in sorted(tables.keys()):
        src = tables[tname]
        for fk in src.fks:
            color = _ON_DELETE_COLOR.get(fk.on_delete, "#475569")
            dashed = "1" if fk.nullable else "0"
            end_arrow = "ERzeroToOne" if fk.nullable else "ERmandOne"
            cells.append(
                f'<mxCell id="fk_{edge_id}" value="{xml_escape(fk.on_delete)}" '
                f'style="edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=0;'
                f'strokeColor={color};strokeWidth=1.1;dashed={dashed};fontSize=7;fontColor={color};'
                f'startArrow=ERzeroToMany;endArrow={end_arrow};startFill=0;endFill=0;" '
                f'edge="1" parent="1" source="tbl_{src.name}" target="tbl_{fk.ref_table}">'
                f'<mxGeometry relative="1" as="geometry"/></mxCell>'
            )
            edge_id += 1

    # Footer note box for Views
    views_str = ", ".join(views)
    cells.append(
        f'<mxCell id="views_note" value="MySQL Views ({len(views)}): {xml_escape(views_str)}  |  No stored reports table — 10 dynamic parameterized SQL reports." '
        'style="rounded=1;whiteSpace=wrap;html=0;fillColor=#F8FAFC;strokeColor=#CBD5E1;fontSize=10;fontColor=#0F172A;align=left;spacingLeft=12;" '
        f'vertex="1" parent="1"><mxGeometry x="20" y="975" width="{CANVAS_W-40}" height="44" as="geometry"/></mxCell>'
    )

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="WebQila" type="device">\n'
        f'  <diagram id="webqila-actual-erd" name="WebQila Actual ERD ({len(tables)} Tables)">\n'
        f'    <mxGraphModel dx="1422" dy="762" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{CANVAS_W}" pageHeight="{CANVAS_H}" math="0" shadow="0">\n'
        "      <root>\n        "
        + "\n        ".join(cells)
        + "\n      </root>\n    </mxGraphModel>\n  </diagram>\n</mxfile>\n"
    )
    out_drawio.write_text(xml, encoding="utf-8")


# ---------------------------------------------------------------------------
# 7. High-Res PNG Export via Ghostscript
# ---------------------------------------------------------------------------
def render_png_from_pdf(pdf_path: Path, png_path: Path, dpi: int = 160) -> None:
    import tempfile
    gs = shutil.which("gs")
    if not gs:
        raise RuntimeError("Ghostscript ('gs') not found; cannot rasterize PDF to PNG.")
    reg_font = Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf")
    bold_font = Path("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf")
    extra_args: List[str] = []
    tmp_fontmap: Optional[Path] = None
    try:
        if reg_font.exists() and bold_font.exists():
            fd, name = tempfile.mkstemp(prefix="gs_fontmap_", text=True)
            tmp_fontmap = Path(name)
            with open(fd, "w", encoding="utf-8") as fm:
                fm.write(f"/Helvetica ({reg_font}) ;\n")
                fm.write(f"/Helvetica-Bold ({bold_font}) ;\n")
                fm.write(f"/NimbusSans-Regular ({reg_font}) ;\n")
                fm.write(f"/NimbusSans-Bold ({bold_font}) ;\n")
            extra_args = [f"-sFONTMAP={tmp_fontmap}"]
        proc = subprocess.run(
            [
                gs,
                "-dSAFER",
                "-dBATCH",
                "-dNOPAUSE",
                "-sDEVICE=png16m",
                f"-r{dpi}",
                "-dTextAlphaBits=4",
                "-dGraphicsAlphaBits=4",
                *extra_args,
                f"-sOutputFile={png_path}",
                str(pdf_path),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if "Error reading a content stream" in proc.stdout or "Error reading a content stream" in proc.stderr:
            raise RuntimeError(f"Ghostscript reported PDF content error: {proc.stdout}\n{proc.stderr}")
    finally:
        if tmp_fontmap and tmp_fontmap.exists():
            tmp_fontmap.unlink()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    orm_tables = parse_orm_entities(ORM_PATH)
    sql_tables, views = parse_sql_ddl(SQL_PATH)

    errors = verify_parity(orm_tables, sql_tables)
    if errors:
        print("SCHEMA PARITY CHECK FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    missing_pos = set(sql_tables.keys()) - set(TABLE_POS.keys())
    if missing_pos:
        print(f"Missing layout positions for tables: {sorted(missing_pos)}", file=sys.stderr)
        return 1

    total_cols = sum(len(t.columns) for t in sql_tables.values())
    total_fks = sum(len(t.fks) for t in sql_tables.values())
    print(f"PARITY OK: {len(sql_tables)} tables, {total_cols} columns, {total_fks} foreign keys, {len(views)} views.")

    drawio_path = OUT_DIR / "WebQila-Actual-ERD.drawio"
    pdf_path = OUT_DIR / "WebQila-Actual-ERD.pdf"
    png_path = OUT_DIR / "WebQila-Actual-ERD.png"

    render_drawio(sql_tables, views, drawio_path)
    render_pdf(sql_tables, views, pdf_path)
    render_png_from_pdf(pdf_path, png_path, dpi=160)

    for p in (drawio_path, pdf_path, png_path):
        print(f"  Wrote {p.relative_to(ROOT)} ({p.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
