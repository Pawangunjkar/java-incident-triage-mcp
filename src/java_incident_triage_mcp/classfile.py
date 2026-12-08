"""
Pure-Python JVM `.class` file parser (struct-based, Java 1.1 through Java 25 / major 69)
and Java signature <-> JVM descriptor matcher.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Optional

_MAGIC = 0xCAFEBABE

_PRIMITIVES = {
    "B": "byte",
    "C": "char",
    "D": "double",
    "F": "float",
    "I": "int",
    "J": "long",
    "S": "short",
    "Z": "boolean",
    "V": "void",
}
_JAVA_TO_JVM_PRIMITIVE = {v: k for k, v in _PRIMITIVES.items()}


class ClassFileError(ValueError):
    """Raised when bytes cannot be parsed as a valid JVM class file."""


@dataclass(frozen=True)
class MemberInfo:
    access_flags: int
    name: str
    descriptor: str


@dataclass(frozen=True)
class ParsedClassFile:
    major_version: int
    minor_version: int
    java_release: str
    access_flags: int
    this_class: str
    super_class: str
    interfaces: tuple[str, ...]
    fields: tuple[MemberInfo, ...]
    methods: tuple[MemberInfo, ...]


@dataclass(frozen=True)
class MemberCheckOutcome:
    status: str  # "exact" | "return_mismatch" | "overload_mismatch" | "missing"
    detail: str
    found_in_class: str = ""
    candidates: tuple[str, ...] = ()


def major_to_java_release(major: int) -> str:
    """Convert JVM class-file major version to human Java release string."""
    if major >= 49:
        return f"Java {major - 44}"
    mapping = {45: "Java 1.1", 46: "Java 1.2", 47: "Java 1.3", 48: "Java 1.4"}
    return mapping.get(major, f"major {major}")


def _read_u1(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 1 > len(buf):
        raise ClassFileError("unexpected EOF reading u1")
    return buf[pos], pos + 1


def _read_u2(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(buf):
        raise ClassFileError("unexpected EOF reading u2")
    return struct.unpack_from(">H", buf, pos)[0], pos + 2


def _read_u4(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 4 > len(buf):
        raise ClassFileError("unexpected EOF reading u4")
    return struct.unpack_from(">I", buf, pos)[0], pos + 4


def _skip_attributes(buf: bytes, pos: int) -> int:
    attr_count, pos = _read_u2(buf, pos)
    for _ in range(attr_count):
        _, pos = _read_u2(buf, pos)  # attribute_name_index
        attr_len, pos = _read_u4(buf, pos)
        if pos + attr_len > len(buf):
            raise ClassFileError("attribute length exceeds class file size")
        pos += attr_len
    return pos


def parse_class_bytes(data: bytes) -> ParsedClassFile:
    """Parse a JVM `.class` byte buffer into class header, super/interfaces, fields, and methods."""
    if len(data) < 10:
        raise ClassFileError("file shorter than 10-byte class header")
    magic, pos = _read_u4(data, 0)
    if magic != _MAGIC:
        raise ClassFileError(f"bad magic 0x{magic:08X} (expected 0xCAFEBABE)")

    minor, pos = _read_u2(data, pos)
    major, pos = _read_u2(data, pos)
    cp_count, pos = _read_u2(data, pos)
    if cp_count < 1:
        raise ClassFileError(f"invalid constant_pool_count {cp_count}")

    cp: list[object] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        tag, pos = _read_u1(data, pos)
        if tag == 1:  # Utf8
            length, pos = _read_u2(data, pos)
            if pos + length > len(data):
                raise ClassFileError("truncated Utf8 constant")
            cp[idx] = data[pos : pos + length].decode("utf-8", errors="replace")
            pos += length
            idx += 1
        elif tag in (3, 4):  # Integer, Float
            pos += 4
            if pos > len(data):
                raise ClassFileError("truncated 4-byte constant")
            idx += 1
        elif tag in (5, 6):  # Long, Double occupy 2 constant-pool slots
            pos += 8
            if pos > len(data):
                raise ClassFileError("truncated 8-byte constant")
            idx += 2
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            val, pos = _read_u2(data, pos)
            cp[idx] = (tag, val)
            idx += 1
        elif tag in (9, 10, 11, 12, 17, 18):  # Field/Method/InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
            pos += 4
            if pos > len(data):
                raise ClassFileError("truncated 4-byte ref constant")
            idx += 1
        elif tag == 15:  # MethodHandle
            pos += 3
            if pos > len(data):
                raise ClassFileError("truncated MethodHandle constant")
            idx += 1
        else:
            raise ClassFileError(f"unsupported constant pool tag {tag} at index {idx}")

    def _utf8(cp_idx: int) -> str:
        if 0 < cp_idx < len(cp) and isinstance(cp[cp_idx], str):
            return cp[cp_idx]
        raise ClassFileError(f"expected Utf8 at constant pool index {cp_idx}")

    def _class_name(cp_idx: int) -> str:
        if cp_idx == 0:
            return ""
        if 0 < cp_idx < len(cp) and isinstance(cp[cp_idx], tuple) and cp[cp_idx][0] == 7:
            return _utf8(cp[cp_idx][1]).replace("/", ".")
        raise ClassFileError(f"expected Class at constant pool index {cp_idx}")

    access_flags, pos = _read_u2(data, pos)
    this_idx, pos = _read_u2(data, pos)
    super_idx, pos = _read_u2(data, pos)
    this_class = _class_name(this_idx)
    super_class = _class_name(super_idx)

    iface_count, pos = _read_u2(data, pos)
    interfaces: list[str] = []
    for _ in range(iface_count):
        if_idx, pos = _read_u2(data, pos)
        interfaces.append(_class_name(if_idx))

    def _read_members() -> list[MemberInfo]:
        nonlocal pos
        cnt, pos = _read_u2(data, pos)
        items: list[MemberInfo] = []
        for _ in range(cnt):
            m_flags, pos = _read_u2(data, pos)
            name_idx, pos = _read_u2(data, pos)
            desc_idx, pos = _read_u2(data, pos)
            pos = _skip_attributes(data, pos)
            items.append(MemberInfo(access_flags=m_flags, name=_utf8(name_idx), descriptor=_utf8(desc_idx)))
        return items

    fields = tuple(_read_members())
    methods = tuple(_read_members())

    return ParsedClassFile(
        major_version=major,
        minor_version=minor,
        java_release=major_to_java_release(major),
        access_flags=access_flags,
        this_class=this_class,
        super_class=super_class,
        interfaces=tuple(interfaces),
        fields=fields,
        methods=methods,
    )


def _decode_field_type(desc: str, pos: int = 0) -> tuple[str, int]:
    arrays = 0
    while pos < len(desc) and desc[pos] == "[":
        arrays += 1
        pos += 1
    if pos >= len(desc):
        return "?", pos
    ch = desc[pos]
    if ch in _PRIMITIVES:
        base = _PRIMITIVES[ch]
        pos += 1
    elif ch == "L":
        semi = desc.find(";", pos + 1)
        if semi == -1:
            base = desc[pos + 1 :].replace("/", ".")
            pos = len(desc)
        else:
            base = desc[pos + 1 : semi].replace("/", ".")
            pos = semi + 1
    else:
        base = ch
        pos += 1
    return base + ("[]" * arrays), pos


def split_method_descriptor(desc: str) -> tuple[list[str], str]:
    """Decode JVM descriptor '(Ljava/lang/String;I)V' into (['java.lang.String', 'int'], 'void')."""
    if not desc.startswith("(") or ")" not in desc:
        t, _ = _decode_field_type(desc, 0)
        return [], t
    close = desc.find(")")
    params_raw = desc[1:close]
    ret_raw = desc[close + 1 :]
    params: list[str] = []
    pos = 0
    while pos < len(params_raw):
        ptype, pos = _decode_field_type(params_raw, pos)
        params.append(ptype)
    rtype, _ = _decode_field_type(ret_raw, 0)
    return params, rtype


def format_method_signature(name: str, desc: str) -> str:
    """Format a JVM method into readable Java style: `JsonNode readTree(java.lang.String)`."""
    if not desc.startswith("("):
        ft, _ = _decode_field_type(desc, 0)
        return f"{ft} {name}"
    params, ret = split_method_descriptor(desc)
    return f"{ret} {name}({', '.join(params)})"


def _normalize_java_type(t: str) -> str:
    cleaned = t.strip()
    if cleaned.endswith("..."):
        cleaned = cleaned[:-3].strip() + "[]"
    return cleaned


def _split_java_params(raw_params: str) -> list[str]:
    s = raw_params.strip()
    if not s:
        return []
    # Split respecting JVM descriptors vs comma-separated Java types
    if "," in s:
        return [_normalize_java_type(p) for p in s.split(",") if p.strip()]
    # Check if raw_params looks like JVM parameter descriptors (e.g., "Ljava/lang/String;I")
    if ";" in s or re.fullmatch(r"(?:\[*(?:[ZBCSIJFD]|L[^;]+;))+", s):
        params, _ = split_method_descriptor(f"({s})V")
        return params
    return [_normalize_java_type(s)]


def _types_match(expected: str, actual: str) -> bool:
    e = expected.strip()
    a = actual.strip()
    if e == a:
        return True
    # Allow unqualified simple names like "String" to match "java.lang.String" or "JsonNode" -> "com.foo.JsonNode"
    if "." not in e and a.rsplit(".", 1)[-1] == e:
        return True
    return False


@dataclass(frozen=True)
class MemberQuery:
    name: str
    params: Optional[list[str]]  # None if bare member name
    return_type: Optional[str]


_NSME_FULL_RE = re.compile(
    r"'?(?:([A-Za-z0-9_.$\[\]]+)\s+)?(?:[A-Za-z0-9_$.]+\.)?([A-Za-z0-9_<>$]+)\(([^)]*)\)'?(?:\s*([\[ZBCSIJFDVL][^;\s]*(?:;)?))?"
)
_NSFE_FULL_RE = re.compile(
    r"Class\s+[A-Za-z0-9_$.]+\s+does not have member field\s+'?(?:([A-Za-z0-9_.$\[\]]+)\s+)?([A-Za-z0-9_$]+)'?"
)


def parse_member_query(raw: str) -> MemberQuery:
    """Parse a member name, Java signature, JVM descriptor, or NoSuchMethodError/NoSuchFieldError message."""
    s = (raw or "").strip()
    for prefix in ("java.lang.NoSuchMethodError:", "java.lang.NoSuchFieldError:", "NoSuchMethodError:", "NoSuchFieldError:"):
        if s.startswith(prefix):
            s = s[len(prefix) :].strip()
    s = s.strip("'\"")

    # Field NSFE style
    fm = _NSFE_FULL_RE.search(s)
    if fm:
        return MemberQuery(name=fm.group(2), params=None, return_type=fm.group(1))

    # Bare JVM descriptor e.g. readTree(Ljava/lang/String;)Lcom/fasterxml/jackson/databind/JsonNode;
    jm = re.match(r"^([A-Za-z0-9_<>$]+)\(([^)]*)\)(.+)$", s)
    if jm and (jm.group(3).startswith(("L", "[", "V", "B", "C", "D", "F", "I", "J", "S", "Z"))):
        p, r = split_method_descriptor(f"({jm.group(2)}){jm.group(3)}")
        return MemberQuery(name=jm.group(1), params=p, return_type=r)

    # Java / JDK 11 NSME style: [ReturnType] [Class.]method(params)
    mm = _NSME_FULL_RE.search(s)
    if mm and "(" in s:
        ret = mm.group(1)
        mname = mm.group(2)
        params = _split_java_params(mm.group(3))
        if not ret and mm.group(4):
            ret, _ = _decode_field_type(mm.group(4), 0)
        return MemberQuery(name=mname, params=params, return_type=ret)

    # Plain method/field name
    plain_name = s.rsplit(".", 1)[-1].strip()
    return MemberQuery(name=plain_name, params=None, return_type=None)


def check_member_in_class(parsed: ParsedClassFile, query: MemberQuery) -> MemberCheckOutcome:
    """Check whether `query` exists on `parsed`, reporting exact matches, return-type diffs, or overloads."""
    matching_methods = [m for m in parsed.methods if m.name == query.name]
    matching_fields = [f for f in parsed.fields if f.name == query.name]

    if query.params is None:
        # Plain name or field lookup
        if matching_fields:
            for f in matching_fields:
                ftype, _ = _decode_field_type(f.descriptor, 0)
                if query.return_type and not _types_match(query.return_type, ftype):
                    return MemberCheckOutcome(
                        status="return_mismatch",
                        detail=f"field '{query.name}' exists, but type differs: expected {query.return_type}, found {ftype}",
                        found_in_class=parsed.this_class,
                        candidates=(format_method_signature(f.name, f.descriptor),),
                    )
            return MemberCheckOutcome(
                status="exact",
                detail=f"field present: {format_method_signature(matching_fields[0].name, matching_fields[0].descriptor)}",
                found_in_class=parsed.this_class,
                candidates=tuple(format_method_signature(f.name, f.descriptor) for f in matching_fields),
            )
        if matching_methods:
            sigs = tuple(format_method_signature(m.name, m.descriptor) for m in matching_methods)
            return MemberCheckOutcome(
                status="exact",
                detail=f"method present ({len(sigs)} overload(s)): {', '.join(sigs[:5])}",
                found_in_class=parsed.this_class,
                candidates=sigs,
            )
        return MemberCheckOutcome(status="missing", detail=f"member '{query.name}' not found")

    if not matching_methods:
        return MemberCheckOutcome(status="missing", detail=f"method '{query.name}' not found")

    param_matched: list[tuple[MemberInfo, list[str], str]] = []
    for m in matching_methods:
        actual_params, actual_ret = split_method_descriptor(m.descriptor)
        if len(actual_params) == len(query.params) and all(
            _types_match(ep, ap) for ep, ap in zip(query.params, actual_params)
        ):
            param_matched.append((m, actual_params, actual_ret))

    if param_matched:
        for m, _, actual_ret in param_matched:
            if not query.return_type or _types_match(query.return_type, actual_ret):
                return MemberCheckOutcome(
                    status="exact",
                    detail=f"present: {format_method_signature(m.name, m.descriptor)}",
                    found_in_class=parsed.this_class,
                    candidates=(format_method_signature(m.name, m.descriptor),),
                )
        _, _, first_ret = param_matched[0]
        return MemberCheckOutcome(
            status="return_mismatch",
            detail=f"name and parameters exist; return type differs: was {query.return_type}, now {first_ret}",
            found_in_class=parsed.this_class,
            candidates=tuple(format_method_signature(m.name, m.descriptor) for m, _, _ in param_matched),
        )

    sigs = tuple(format_method_signature(m.name, m.descriptor) for m in matching_methods)
    return MemberCheckOutcome(
        status="overload_mismatch",
        detail=f"method '{query.name}' exists only with different parameter(s): {', '.join(sigs[:5])}",
        found_in_class=parsed.this_class,
        candidates=sigs,
    )
