"""
JVM fatal crash file (`hs_err_pid*.log`) parser and classifier.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from java_incident_triage_mcp.redact import redact_text

_SIG_RE = re.compile(r"^#\s*(SIG[A-Z0-9]+|EXCEPTION_[A-Z0-9_]+)\s*\(([^)]+)\)")
_JRE_RE = re.compile(r"^#\s*JRE version:\s*(.+)$")
_VM_RE = re.compile(r"^#\s*Java VM:\s*(.+)$")
_PROB_FRAME_RE = re.compile(r"^([JCjVv])\s+\[?([^\]\s]+)\]?(?:\s+(.*))?$")
_NATIVE_OOM_RE = re.compile(
    r"^#\s*Native memory allocation \((mmap|malloc|realloc)\) failed to allocate\s+(\d+)\s+bytes(?:\s+\([^)]+\))?\s*(?:for\s+(.+))?$"
)
_OOM_REASON_RE = re.compile(r"^#\s*Out of Memory Error\s*\(([^)]+)\)")
_POSSIBLE_CAUSE_RE = re.compile(r"^#\s*Possible reasons?:\s*(.+)$")
_CURRENT_THREAD_RE = re.compile(r"^Current thread\s*\([^)]+\):\s*(.+)$")
_CMDLINE_RE = re.compile(r"^Command Line:\s*(.+)$")
_JVM_ARGS_RE = re.compile(r"^jvm_args:\s*(.+)$")


@dataclass
class HsErrAnalysis:
    is_hs_err: bool
    signal: str = ""
    signal_detail: str = ""
    siginfo: str = ""
    jre_version: str = ""
    vm_build: str = ""
    frame_type: str = ""  # "J" | "j" | "V" | "C" | "v"
    frame_library: str = ""
    frame_detail: str = ""
    native_oom_alloc: str = ""  # "mmap" | "malloc"
    native_oom_bytes: int = 0
    native_oom_reason: str = ""
    oom_location: str = ""
    command_line: str = ""
    jvm_args: str = ""
    current_thread: str = ""
    java_frames: list[str] = field(default_factory=list)
    container_info: list[str] = field(default_factory=list)
    rule_id: str = ""
    title: str = ""
    explanation: str = ""
    next_steps: list[str] = field(default_factory=list)

    def compiled_method_hint(self) -> str:
        """For `J` frames, extract `<class>::<method>` suitable for `-XX:CompileCommand=exclude`."""
        if self.frame_type != "J":
            return ""
        # Example: J 4821 c2 com.acme.Hot.compute(I)I (124 bytes) @ 0x...
        m = re.search(r"\b([A-Za-z0-9_.$/]+)\.([A-Za-z0-9_<>$]+)\(", self.frame_library + " " + self.frame_detail)
        if m:
            cls = m.group(1).replace("/", ".")
            return f"{cls}::{m.group(2)}"
        return ""

    def format(self) -> str:
        if not self.is_hs_err:
            return "❌ Evidence does not appear to be a HotSpot hs_err_pid crash file."

        lines = [f"💥 JVM Crash Analysis ({self.rule_id or 'CRASH'}) — {self.title or 'Fatal error'}"]
        if self.signal:
            lines.append(f"  • Signal: {self.signal} ({self.signal_detail})")
        if self.siginfo:
            lines.append(f"  • siginfo: {self.siginfo}")
        if self.jre_version:
            lines.append(f"  • JRE: {self.jre_version}")
        if self.vm_build:
            lines.append(f"  • VM: {self.vm_build}")
        if self.frame_type:
            lines.append(
                f"  • Problematic frame [{self.frame_type}]: {self.frame_library}"
                + (f" {self.frame_detail}" if self.frame_detail else "")
            )
        if self.native_oom_alloc:
            mb = self.native_oom_bytes / (1024 * 1024)
            lines.append(
                f"  • Native OOM: {self.native_oom_alloc} failed allocating {self.native_oom_bytes:,} bytes ({mb:.1f} MB)"
                + (f" for {self.native_oom_reason}" if self.native_oom_reason else "")
            )
        if self.oom_location:
            lines.append(f"  • HotSpot OOM site: {self.oom_location}")
        if self.current_thread:
            lines.append(f"  • Current thread: {self.current_thread}")
        if self.command_line:
            lines.append(f"  • Command Line: {redact_text(self.command_line)}")
        elif self.jvm_args:
            lines.append(f"  • jvm_args: {redact_text(self.jvm_args)}")

        if self.java_frames:
            lines.append("\nStack (top Java frames):")
            for fr in self.java_frames[:12]:
                lines.append(f"  {fr}")

        if self.container_info:
            lines.append("\nContainer info:")
            for c in self.container_info[:8]:
                lines.append(f"  • {c}")

        if self.explanation:
            lines.append(f"\nDiagnosis:\n  {self.explanation}")

        if self.next_steps:
            lines.append("\nRecommended actions:")
            for idx, step in enumerate(self.next_steps, start=1):
                lines.append(f"  {idx}. {step}")

        return "\n".join(lines)


def analyze_hs_err(raw: str) -> HsErrAnalysis:
    """Parse and classify a HotSpot `hs_err_pid*.log` file."""
    if "# A fatal error has been detected by the Java Runtime Environment" not in (raw or ""):
        return HsErrAnalysis(is_hs_err=False)

    res = HsErrAnalysis(is_hs_err=True)
    lines = raw.splitlines()
    in_java_stack = False
    in_container = False
    saw_problematic_header = False

    for line in lines:
        s = line.strip()
        if not s:
            in_java_stack = False
            in_container = False
            continue

        if m := _NATIVE_OOM_RE.match(line):
            res.native_oom_alloc = m.group(1)
            res.native_oom_bytes = int(m.group(2))
            res.native_oom_reason = (m.group(3) or "").strip()
            continue
        if m := _OOM_REASON_RE.match(line):
            res.oom_location = m.group(1).strip()
            continue
        if m := _SIG_RE.match(line):
            res.signal = m.group(1)
            res.signal_detail = m.group(2).strip()
            continue
        if m := _JRE_RE.match(line):
            res.jre_version = m.group(1).strip()
            continue
        if m := _VM_RE.match(line):
            res.vm_build = m.group(1).strip()
            continue
        if s.startswith("# Problematic frame:"):
            saw_problematic_header = True
            continue
        if saw_problematic_header and s.startswith("#"):
            saw_problematic_header = False
            body = s.lstrip("#").strip()
            pm = _PROB_FRAME_RE.match(body)
            if pm:
                res.frame_type = pm.group(1)
                res.frame_library = pm.group(2).strip()
                res.frame_detail = (pm.group(3) or "").strip()
            else:
                res.frame_detail = body
            continue
        if line.startswith("siginfo:"):
            res.siginfo = line.split(":", 1)[1].strip()
            continue
        if m := _CURRENT_THREAD_RE.match(s):
            res.current_thread = m.group(1).strip()
            continue
        if m := _CMDLINE_RE.match(s):
            res.command_line = m.group(1).strip()
            continue
        if m := _JVM_ARGS_RE.match(s):
            res.jvm_args = m.group(1).strip()
            continue
        if s.startswith("Java frames:"):
            in_java_stack = True
            continue
        if in_java_stack and (s.startswith("j ") or s.startswith("J ") or s.startswith("v ") or s.startswith("C ")):
            res.java_frames.append(s)
            continue
        if "container (memory and CPU info)" in line or line.startswith("OS Container:"):
            in_container = True
            res.container_info.append(s)
            continue
        if in_container:
            if s.startswith(("Memory Limit", "CPU", "memory_", "cpu_", "host ")):
                res.container_info.append(s)
            else:
                in_container = False

    # Classify
    if res.native_oom_alloc:
        res.rule_id = "CRASH-001"
        res.title = f"Native memory allocation failure ({res.native_oom_alloc})"
        res.explanation = (
            f"The JVM failed to reserve/allocate {res.native_oom_bytes:,} bytes of native OS memory "
            f"({res.native_oom_alloc}). Common causes: container cgroup memory limit hit, "
            "`-Xmx` plus Metaspace/threads/direct buffers exceeding host/container RAM, "
            "OS `vm.max_map_count` limit (`mmap`), or a thread/JNI native leak."
        )
        res.next_steps = [
            "Compare container memory limit with `-Xmx` + Metaspace + DirectMemory + thread stacks (`-Xss`).",
            "Check `vm.max_map_count` (`sysctl vm.max_map_count`) if `mmap` failed on a small allocation.",
            "Enable `-XX:NativeMemoryTracking=summary` to track native arenas via `appserver-mcp` `jvm_native_memory`.",
        ]
    elif res.frame_type == "C":
        lib = res.frame_library
        res.rule_id = "CRASH-002"
        res.title = f"Native library crash in {lib}"
        res.explanation = (
            f"The fatal {res.signal or 'signal'} occurred inside native library `{lib}` (frame type `C`). "
            "This points to a bug, ABI mismatch, use-after-free, or invalid pointer in JNI code or a native agent."
        )
        res.next_steps = [
            f"Inspect `{lib}` version and its compatibility with this OS/glibc and JDK build.",
            "Check JNI callers in the top Java frames above or test disabling non-essential native `-agentlib`/`-agentpath` flags.",
        ]
    elif res.frame_type in ("V", "v"):
        res.rule_id = "CRASH-003"
        res.title = f"JVM internal crash in {res.frame_library or 'libjvm'}"
        res.explanation = (
            f"The fatal {res.signal or 'signal'} happened inside JVM internal/stub code (`{res.frame_type}`: "
            f"{res.frame_library}). This indicates either a HotSpot VM/GC bug, corrupted heap/native memory from JNI, "
            "or faulty hardware/kernel."
        )
        res.next_steps = [
            "Check whether a newer patch release exists for your JDK version and upgrade.",
            "Audit any native `-agentlib`, `-agentpath`, or JNI libraries for heap corruption.",
        ]
    elif res.frame_type == "J":
        method_hint = res.compiled_method_hint()
        res.rule_id = "CRASH-004"
        res.title = f"Crash in JIT-compiled Java method ({method_hint or res.frame_library})"
        res.explanation = (
            f"The crash happened while executing JIT-compiled code (frame type `J`: "
            f"`{method_hint or res.frame_library}`). While a JIT compiler bug can cause this, "
            "it can also be triggered by memory corruption or unsafe `sun.misc.Unsafe` / off-heap access."
        )
        exclude_flag = f"-XX:CompileCommand=exclude,{method_hint}" if method_hint else "-XX:CompileCommand=exclude,<class>::<method>"
        res.next_steps = [
            f"Immediate workaround while upgrading the JDK: exclude compilation with `{exclude_flag}`.",
            "Upgrade to the latest JDK update release and check release notes for C2 compiler fixes.",
        ]
    else:
        res.rule_id = "CRASH-005"
        res.title = f"JVM fatal error ({res.signal or 'unknown signal'})"
        res.explanation = (
            f"The JVM aborted with signal {res.signal or 'unknown'}. Inspect the problematic frame, native memory lines, "
            "and OS kernel logs (`dmesg`) for external signals or hardware faults."
        )
        res.next_steps = [
            "Inspect the full `hs_err` header and current thread stack trace.",
        ]

    return res
