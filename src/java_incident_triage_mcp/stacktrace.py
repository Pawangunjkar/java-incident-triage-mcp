"""
Java stack-trace parser: exception chains, `... N more` reconstruction, multi-trace
splitting, logging-prefix stripping, recursion cycle detection, JEP 358 helpful NPE
extraction, and root-cause frame ranking.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Ported from appserver-mcp.
Ported from pulse-jdwp.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from java_incident_triage_mcp.redact import redact_text

# Frame: optional module prefix (`java.base@21/` or `app//` or `//`), class.method(File.java:42)
_FRAME_RE = re.compile(
    r"^\s*at\s+"
    r"(?:([A-Za-z0-9_.$-]+(?:@[A-Za-z0-9._+-]+)?)\/\/?|"
    r"\/\/)?"
    r"([A-Za-z0-9_$.<>]+)\.([A-Za-z0-9_<>$]+)"
    r"\(([^():\n]+)(?::(\d+))?\)"
)
_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*([A-Za-z_][A-Za-z0-9_$.]*)(?::\s*(.*))?$")
_SUPPRESSED_RE = re.compile(r"^\s*Suppressed:\s*([A-Za-z_][A-Za-z0-9_$.]*)(?::\s*(.*))?$")
_MORE_RE = re.compile(r"^\s*\.\.\.\s+(\d+)\s+more\s*$")
_HEADER_RE = re.compile(
    r'^(?:Exception in thread "[^"]*"\s+)?([A-Za-z_][A-Za-z0-9_$.]*(?:Exception|Error|Throwable)(?:\$[A-Za-z0-9_]+)?)(?::\s*(.*))?$'
)

# Log prefixes before an exception header on line 1 (Logback/Log4j2/JUL/WebLogic/WAS/Liberty)
_LOG_PREFIX_RE = re.compile(
    r"^(?:"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?\s+|"
    r"\d{2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?\s+|"
    r"\d{2}:\d{2}:\d{2}(?:[.,]\d{1,3})?\s+|"
    r"\[[^\]]+\]\s+|"
    r"####<[^>]+>\s*"
    r")"
)
_LEVEL_THREAD_LOGGER_RE = re.compile(
    r"^(?:(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|SEVERE|FATAL)\s+)?"
    r"(?:\d+\s+---\s+)?"
    r"(?:\[[^\]]+\]\s+)?"
    r"(?:\([^)]+\)\s+)?"
    r"(?:[A-Za-z0-9_.$/\[\]-]+\s+:\s+|[A-Za-z0-9_.$]+\s+-\s+)?"
)

_JDK_PREFIXES = ("java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.")
_FRAMEWORK_PREFIXES = (
    "org.apache.",
    "org.springframework.",
    "org.hibernate.",
    "org.jboss.",
    "io.undertow.",
    "io.netty.",
    "weblogic.",
    "com.ibm.",
    "org.eclipse.",
    "com.fasterxml.",
    "ch.qos.logback.",
    "org.slf4j.",
    "org.junit.",
)
_GENERATED_MARKERS = (
    "$$EnhancerBySpringCGLIB$$",
    "$$SpringCGLIB$$",
    "$HibernateProxy$",
    "jdk.proxy",
    "$Proxy",
    "GeneratedMethodAccessor",
    "MethodHandleAccessor",
    "<generated>",
)

# JEP 358 helpful NullPointerException message patterns
_HELPFUL_NPE_RE = re.compile(
    r'^(Cannot (?:invoke|read field|assign field|load from|store to|read the array length|throw exception|enter synchronized block)[^"]*?(?:"([^"]+)"[^"]*?)?)\s+because\s+"([^"]+)"\s+is\s+null',
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HelpfulNpeDetail:
    action: str
    target: str
    null_expression: str
    missing_debug_info: bool


@dataclass(frozen=True)
class RecursionCycle:
    cycle_length: int
    repeats: int
    frames: tuple["Frame", ...]
    app_frames: tuple["Frame", ...]


@dataclass(frozen=True)
class Frame:
    class_name: str
    method: str
    file_name: str
    line: int
    module: str = ""
    raw: str = ""
    elided: bool = False
    kind: str = "app"  # "app" | "framework" | "jdk" | "generated"

    @property
    def fq_method(self) -> str:
        return f"{self.class_name}.{self.method}"

    @property
    def location(self) -> str:
        return f"{self.class_name}:{self.line}" if self.line > 0 else self.class_name

    @property
    def is_lambda(self) -> bool:
        return ".lambda$" in self.fq_method or "$lambda$" in self.method


@dataclass
class ExceptionLink:
    kind: str  # "thrown" | "caused_by" | "suppressed"
    exc_class: str
    message: str
    frames: list[Frame] = field(default_factory=list)
    omitted: int = 0
    raw_frame_count: int = 0


@dataclass(frozen=True)
class Candidate:
    frame: Frame
    link_kind: str
    exc_class: str
    rank: int

    @property
    def location(self) -> str:
        return self.frame.location


@dataclass
class StackAnalysis:
    chain: list[ExceptionLink]
    app_packages: tuple[str, ...] = ()
    cycle: Optional[RecursionCycle] = None
    helpful_npe: Optional[HelpfulNpeDetail] = None

    @property
    def thrown(self) -> Optional[ExceptionLink]:
        return self.chain[0] if self.chain else None

    @property
    def root(self) -> Optional[ExceptionLink]:
        non_suppressed = [link for link in self.chain if link.kind != "suppressed"]
        if non_suppressed:
            return non_suppressed[-1]
        return self.chain[-1] if self.chain else None

    def is_app_frame(self, frame: Frame) -> bool:
        if frame.kind == "generated" or frame.line <= 0:
            return False
        if frame.file_name in ("Unknown Source", "Native Method", "<generated>"):
            return False
        if self.app_packages:
            return any(frame.class_name.startswith(pkg) for pkg in self.app_packages)
        return frame.kind == "app"

    def root_cause_frame(self) -> Optional[Frame]:
        root_link = self.root
        if root_link:
            for fr in root_link.frames:
                if self.is_app_frame(fr):
                    return fr
        for fr_cand in self.candidates(limit=1):
            return fr_cand.frame
        if root_link:
            for fr in root_link.frames:
                if fr.kind != "generated" and fr.line > 0:
                    return fr
        return None

    def candidates(self, limit: int = 5) -> list[Candidate]:
        """Rank app frames with root-cause link first, outer links next, suppressed last."""
        non_suppressed = [link for link in self.chain if link.kind != "suppressed"]
        suppressed = [link for link in self.chain if link.kind == "suppressed"]
        ordered_links: list[tuple[int, ExceptionLink]] = []
        for idx, link in enumerate(reversed(non_suppressed)):
            ordered_links.append((idx, link))
        for idx, link in enumerate(suppressed):
            ordered_links.append((100 + idx, link))

        seen: set[str] = set()
        out: list[Candidate] = []
        for depth_rank, link in ordered_links:
            for frame_idx, fr in enumerate(link.frames):
                if not self.is_app_frame(fr):
                    continue
                if fr.location in seen:
                    continue
                seen.add(fr.location)
                out.append(
                    Candidate(
                        frame=fr,
                        link_kind=link.kind,
                        exc_class=link.exc_class,
                        rank=depth_rank * 1000 + frame_idx,
                    )
                )
        out.sort(key=lambda c: c.rank)
        return out[: max(1, limit)]

    def package_filter(self) -> str:
        if self.app_packages:
            return self.app_packages[0]
        cands = self.candidates(limit=1)
        if cands:
            parts = cands[0].frame.class_name.split(".")
            if len(parts) >= 2:
                return ".".join(parts[:2])
            return parts[0]
        return ""

    def search_text(self) -> str:
        parts: list[str] = []
        for link in self.chain:
            parts.append(f"{link.exc_class}: {link.message}".strip())
            for fr in link.frames[:8]:
                parts.append(fr.raw or f"{fr.fq_method}({fr.file_name}:{fr.line})")
        return "\n".join(parts)

    def format_chain(self) -> str:
        if not self.chain:
            return "  (no exception chain parsed)"
        lines: list[str] = []
        for idx, link in enumerate(self.chain):
            prefix = "Thrown:" if link.kind == "thrown" else ("Caused by:" if link.kind == "caused_by" else "Suppressed:")
            msg = f": {link.message}" if link.message else ""
            marker = "  ← root cause" if link is self.root and len(self.chain) > 1 else ""
            raw_n = link.raw_frame_count or len(link.frames)
            extra = f" (+{link.omitted} elided reconstructed)" if link.omitted else ""
            lines.append(f"  {idx + 1}. {prefix} {link.exc_class}{msg} [{raw_n} frames{extra}]{marker}")
        return "\n".join(lines)


def _strip_log_prefix(line: str) -> str:
    cur = line.strip()
    for _ in range(3):
        nxt = _LOG_PREFIX_RE.sub("", cur, count=1).strip()
        if nxt == cur:
            break
        cur = nxt
    cur = _LEVEL_THREAD_LOGGER_RE.sub("", cur, count=1).strip()
    return cur


def _classify_frame(class_name: str, method: str, file_name: str, line_num: int) -> str:
    joined = f"{class_name}.{method}({file_name})"
    if file_name in ("Native Method", "Unknown Source", "<generated>") or line_num <= 0:
        if any(m in joined for m in _GENERATED_MARKERS) or file_name in ("Native Method", "Unknown Source", "<generated>"):
            return "generated"
    if any(m in joined for m in _GENERATED_MARKERS):
        return "generated"
    if class_name.startswith(_JDK_PREFIXES):
        return "jdk"
    if class_name.startswith(_FRAMEWORK_PREFIXES):
        return "framework"
    return "app"


def is_app_class(class_name: str, app_packages: tuple[str, ...] = ()) -> bool:
    if any(m in class_name for m in _GENERATED_MARKERS):
        return False
    if app_packages:
        return any(class_name.startswith(pkg) for pkg in app_packages)
    return not class_name.startswith(_JDK_PREFIXES) and not class_name.startswith(_FRAMEWORK_PREFIXES)


def _parse_frame(line: str) -> Optional[Frame]:
    m = _FRAME_RE.match(line)
    if not m:
        return None
    module = (m.group(1) or "").strip()
    cls = m.group(2)
    method = m.group(3)
    file_name = m.group(4).strip()
    line_num = int(m.group(5)) if m.group(5) else 0
    kind = _classify_frame(cls, method, file_name, line_num)
    return Frame(
        class_name=cls,
        method=method,
        file_name=file_name,
        line=line_num,
        module=module,
        raw=line.strip(),
        elided=False,
        kind=kind,
    )


def extract_helpful_npe(message: str) -> Optional[HelpfulNpeDetail]:
    """Parse JEP 358 helpful NullPointerException messages."""
    if not message:
        return None
    m = _HELPFUL_NPE_RE.match(message.strip())
    if not m:
        return None
    action = m.group(1).strip()
    target = (m.group(2) or "").strip()
    expr = m.group(3).strip()
    missing_debug = bool(re.fullmatch(r"<local\d+>", expr))
    return HelpfulNpeDetail(
        action=action,
        target=target,
        null_expression=expr,
        missing_debug_info=missing_debug,
    )


def _detect_recursion_cycle(
    frames: list[Frame],
    app_packages: tuple[str, ...] = (),
) -> Optional[RecursionCycle]:
    """Find shortest repeating block of frames (len 1..20, repeats >= 5)."""
    if len(frames) < 5:
        return None
    keys = [f"{fr.class_name}.{fr.method}:{fr.line}" for fr in frames]
    n = len(keys)
    max_len = min(20, n // 5)
    for k in range(1, max_len + 1):
        for start in range(0, min(15, n - k * 5 + 1)):
            pattern = keys[start : start + k]
            repeats = 1
            pos = start + k
            while pos + k <= n and keys[pos : pos + k] == pattern:
                repeats += 1
                pos += k
            if repeats >= 5:
                cycle_frames = tuple(frames[start : start + k])
                app_fr = tuple(
                    fr
                    for fr in cycle_frames
                    if (any(fr.class_name.startswith(p) for p in app_packages) if app_packages else fr.kind == "app")
                )
                return RecursionCycle(
                    cycle_length=k,
                    repeats=repeats,
                    frames=cycle_frames,
                    app_frames=app_fr,
                )
    return None


def _reconstruct_elided_frames(chain: list[ExceptionLink]) -> None:
    """Reconstruct `... N more` frames from the enclosing exception link."""
    prev_non_suppressed: Optional[ExceptionLink] = None
    last_link: Optional[ExceptionLink] = None
    for link in chain:
        link.raw_frame_count = len(link.frames)
        enclosing = prev_non_suppressed if link.kind == "caused_by" else last_link
        if link.omitted > 0 and enclosing and enclosing.frames:
            elided_tail = enclosing.frames[-link.omitted :]
            for fr in elided_tail:
                link.frames.append(
                    Frame(
                        class_name=fr.class_name,
                        method=fr.method,
                        file_name=fr.file_name,
                        line=fr.line,
                        module=fr.module,
                        raw=fr.raw,
                        elided=True,
                        kind=fr.kind,
                    )
                )
        if link.kind != "suppressed":
            prev_non_suppressed = link
        last_link = link


def parse_stack_trace(raw: str, app_packages: tuple[str, ...] = ()) -> StackAnalysis:
    """Parse a single Java stack trace into an analyzed exception chain."""
    if not raw or not raw.strip():
        return StackAnalysis(chain=[], app_packages=app_packages)

    chain: list[ExceptionLink] = []
    cur: Optional[ExceptionLink] = None

    for line in raw.splitlines():
        if not line.strip():
            continue

        fr = _parse_frame(line)
        if fr is not None:
            if cur is None:
                cur = ExceptionLink(kind="thrown", exc_class="(unknown exception)", message="")
                chain.append(cur)
            cur.frames.append(fr)
            continue

        cm = _CAUSED_BY_RE.match(line)
        if cm:
            cur = ExceptionLink(
                kind="caused_by",
                exc_class=cm.group(1),
                message=redact_text((cm.group(2) or "").strip()),
            )
            chain.append(cur)
            continue

        sm = _SUPPRESSED_RE.match(line)
        if sm:
            cur = ExceptionLink(
                kind="suppressed",
                exc_class=sm.group(1),
                message=redact_text((sm.group(2) or "").strip()),
            )
            chain.append(cur)
            continue

        mm = _MORE_RE.match(line)
        if mm and cur is not None:
            cur.omitted = int(mm.group(1))
            continue

        if cur is None:
            stripped = _strip_log_prefix(line)
            hm = _HEADER_RE.match(stripped) or _HEADER_RE.match(line.strip())
            if hm:
                cur = ExceptionLink(
                    kind="thrown",
                    exc_class=hm.group(1),
                    message=redact_text((hm.group(2) or "").strip()),
                )
                chain.append(cur)
                continue
        else:
            # Handle framework wrappers (e.g., Spring/WebLogic) continuing header onto next line before frames
            if not cur.frames:
                hm = _HEADER_RE.match(line.strip())
                if hm and ("Exception" in hm.group(1) or "Error" in hm.group(1)):
                    cur = ExceptionLink(
                        kind="caused_by",
                        exc_class=hm.group(1),
                        message=redact_text((hm.group(2) or "").strip()),
                    )
                    chain.append(cur)

    _reconstruct_elided_frames(chain)

    root = next((l for l in reversed(chain) if l.kind != "suppressed"), chain[-1] if chain else None)
    cycle = None
    helpful_npe = None
    if root:
        if root.exc_class.endswith("StackOverflowError"):
            cycle = _detect_recursion_cycle(root.frames, app_packages)
        if root.exc_class.endswith("NullPointerException"):
            helpful_npe = extract_helpful_npe(root.message)

    return StackAnalysis(
        chain=chain,
        app_packages=app_packages,
        cycle=cycle,
        helpful_npe=helpful_npe,
    )


def parse_multiple_traces(raw: str, app_packages: tuple[str, ...] = ()) -> list[StackAnalysis]:
    """Split a block of text containing one or more stack traces into separate StackAnalysis objects."""
    if not raw or not raw.strip():
        return []

    lines = raw.splitlines()
    blocks: list[list[str]] = []
    cur_block: list[str] = []
    saw_frame_or_caused = False

    for line in lines:
        s = line.strip()
        if not s:
            if cur_block and saw_frame_or_caused:
                blocks.append(cur_block)
                cur_block = []
                saw_frame_or_caused = False
            continue

        is_continuation = bool(
            _FRAME_RE.match(line)
            or _CAUSED_BY_RE.match(line)
            or _SUPPRESSED_RE.match(line)
            or _MORE_RE.match(line)
        )
        if is_continuation:
            cur_block.append(line)
            if _FRAME_RE.match(line) or _CAUSED_BY_RE.match(line):
                saw_frame_or_caused = True
            continue

        stripped = _strip_log_prefix(line)
        hm = _HEADER_RE.match(stripped) or _HEADER_RE.match(s)
        if hm and cur_block and saw_frame_or_caused:
            blocks.append(cur_block)
            cur_block = [line]
            saw_frame_or_caused = False
        elif hm or not saw_frame_or_caused:
            if not cur_block and not hm:
                continue
            if hm:
                cur_block = [line]
            else:
                cur_block.append(line)
        else:
            # Non-stack prose after a trace ends the current trace block
            blocks.append(cur_block)
            cur_block = []
            saw_frame_or_caused = False

    if cur_block and (saw_frame_or_caused or _HEADER_RE.match(_strip_log_prefix(cur_block[0]))):
        blocks.append(cur_block)

    if not blocks:
        single = parse_stack_trace(raw, app_packages=app_packages)
        return [single] if single.chain else []

    analyses = [parse_stack_trace("\n".join(b), app_packages=app_packages) for b in blocks]
    return [a for a in analyses if a.chain]
