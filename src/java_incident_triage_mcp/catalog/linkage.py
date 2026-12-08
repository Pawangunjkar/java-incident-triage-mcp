"""
Linkage, classloader, JDK module encapsulation, and logging-binding clash rules.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from typing import Optional

from java_incident_triage_mcp.catalog import (
    Match,
    Rule,
    Signals,
    find_exception_match,
    quote_evidence,
)

# JDK 11+: 'java.lang.String com.acme.Foo.bar(int)' or 'void com.acme.Foo.bar(java.lang.String)'
_JDK11_NSME_RE = re.compile(
    r"'?(?:[A-Za-z0-9_.$\[\]]+\s+)?([A-Za-z0-9_$.]+)\.([A-Za-z0-9_<>$]+)\(([^)]*)\)'?"
)
# Older style: com.acme.Foo.bar(I)Ljava/lang/String;
_OLD_NSME_RE = re.compile(
    r"\b([A-Za-z0-9_$.]+)\.([A-Za-z0-9_<>$]+)\(([^)]*)\)(?:\[*(?:[ZBCSIJFDV]|L[^;\s]+;))"
)
# NoSuchFieldError: Class X does not have member field 'type name' or older bare message
_NSFE_RE = re.compile(r"Class\s+([A-Za-z0-9_$.]+)\s+does not have member field\s+'?(?:[^'\s]+\s+)?([A-Za-z0-9_$]+)'?")

_COULD_NOT_INIT_RE = re.compile(r"Could not initialize class\s+([A-Za-z0-9_$.]+)")
_JAVAX_JAKARTA_RE = re.compile(r"\bjavax[./](servlet|persistence|validation|annotation)\b")
_JAKARTA_CONTEXT_RE = re.compile(
    r"(?:org\.springframework\.boot\b.*(?:3\.|jakarta)|org\.apache\.catalina\b|jakarta\.(?:servlet|persistence|validation)|Spring Boot 3|Tomcat 1[01])",
    re.IGNORECASE,
)
_JEP320_RE = re.compile(r"\b(javax[./](?:xml[./]bind|activation|xml[./]ws|jws)|javax[./]annotation[./]PostConstruct)\b")
_UNSUPPORTED_VER_RE = re.compile(r"class file version\s+(\d+)\.(\d+).*?up to\s+(\d+)\.(\d+)", re.IGNORECASE)
_SAME_CLASS_CCE_RE = re.compile(r"(?:class\s+)?([A-Za-z0-9_$.]+)\s+cannot be cast to\s+(?:class\s+)?\1\b")
_OPENS_RE = re.compile(r'module\s+([A-Za-z0-9_.]+)\s+does not "(?:opens|open|exports)\s+([A-Za-z0-9_.]+)"\s+to unnamed module')
_SLF4J_RE = re.compile(
    r"(Class path contains multiple SLF4J bindings|"
    r"No SLF4J providers were found|"
    r'Failed to load class "org\.slf4j\.impl\.StaticLoggerBinder"|'
    r"Detected both log4j-over-slf4j\.jar AND bound slf4j-log4j12\.jar on the class path)"
)


def parse_linkage_target(text: str) -> tuple[str, str]:
    """Extract `(class_name, member)` from a NoSuchMethodError or NoSuchFieldError message."""
    if not text:
        return "", ""
    m_old = _OLD_NSME_RE.search(text)
    if m_old:
        return m_old.group(1), f"{m_old.group(2)}({m_old.group(3)}){text[m_old.end(3)+1:].split()[0]}"
    m_11 = _JDK11_NSME_RE.search(text)
    if m_11:
        return m_11.group(1), f"{m_11.group(2)}({m_11.group(3)})"
    m_f = _NSFE_RE.search(text)
    if m_f:
        return m_f.group(1), m_f.group(2)
    return "", ""


def _match_nsme_nsfe(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoSuchMethodError", "NoSuchFieldError"))
    if not hit:
        return None
    depth, link, _ = hit
    msg = link.message or sig.raw_text
    cls_name, member = parse_linkage_target(msg)
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={
            "class_name": cls_name,
            "member": member,
            "raw_member_text": f"{link.exc_class}: {link.message}",
        },
        depth=depth,
    )



def _initializer_cause(sig: Signals, cls_name: str) -> tuple[str, str]:
    """What the static initializer threw: the link after ExceptionInInitializerError, and its top frame.

    Prefers the ExceptionInInitializerError raised from `<clinit>` of the named class. Returns
    ("", "") when the evidence holds no such chain (the first failure may be in an older log).
    """
    best: tuple[str, str] = ("", "")
    short = cls_name.rsplit(".", 1)[-1] if cls_name else ""
    for analysis in sig.analyses or []:
        chain = analysis.chain
        for i, link in enumerate(chain):
            if not link.exc_class.endswith("ExceptionInInitializerError"):
                continue
            # JDK 18+ may put the original exception in the message instead of a Caused by link.
            cause = chain[i + 1] if i + 1 < len(chain) else None
            text = f"{cause.exc_class}: {cause.message}".rstrip(": ") if cause else (link.message or "").strip()
            frames = (cause.frames if cause and cause.frames else link.frames) or []
            frame = f"{frames[0].fq_method}({frames[0].file_name}:{frames[0].line})" if frames else ""
            for_this_class = any(f"{short}.<clinit>" in f"{fr.fq_method}" for fr in link.frames) if short else False
            if text and (for_this_class or not best[0]):
                best = (text, frame)
                if for_this_class:
                    return best
    return best

def _match_could_not_init(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoClassDefFoundError",), _COULD_NOT_INIT_RE)
    if not hit:
        return None
    depth, link, m = hit
    cls_name = m.group(1) if m else ""
    eiie = find_exception_match(sig, ("ExceptionInInitializerError",))
    ev = [f"{link.exc_class}: {link.message}"]
    init_cause, init_frame = _initializer_cause(sig, cls_name)
    if init_cause:
        ev.append(f"Initial failure: ExceptionInInitializerError caused by {init_cause}"
                  + (f" at {init_frame}" if init_frame else ""))
    elif eiie:
        ev.append(f"Initial failure: {eiie[1].exc_class}: {eiie[1].message}")
    elif f"ExceptionInInitializerError" in sig.raw_text:
        for ln in sig.raw_text.splitlines():
            if "ExceptionInInitializerError" in ln:
                ev.append(ln.strip())
                break
    else:
        ev.append(
            "No ExceptionInInitializerError in this evidence: it is thrown once, on the class's first use "
            "after a start, so search the log from the last restart"
        )
    return Match(
        confidence="high",
        evidence=quote_evidence(*ev),
        extracted={
            "class_name": cls_name,
            "has_eiie": bool(eiie or init_cause or "ExceptionInInitializerError" in sig.raw_text),
            "init_cause": init_cause,
            "init_cause_frame": init_frame,
        },
        depth=depth,
    )


def _match_javax_jakarta(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoClassDefFoundError", "ClassNotFoundException"))
    if not hit:
        return None
    depth, link, _ = hit
    combined = f"{link.message}\n{sig.all_frames_text()}"
    jm = _JAVAX_JAKARTA_RE.search(link.message or "")
    if not jm:
        return None
    if not (_JAKARTA_CONTEXT_RE.search(combined) or "jakarta." in combined):
        return None
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={"javax_pkg": f"javax.{jm.group(1)}"},
        depth=depth,
    )


def _match_jep320(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoClassDefFoundError", "ClassNotFoundException"))
    if not hit:
        return None
    depth, link, _ = hit
    jm = _JEP320_RE.search(link.message or "")
    if not jm:
        return None
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={"missing_ee_pkg": jm.group(1).replace("/", ".")},
        depth=depth,
    )


def _match_other_cnfe(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("NoClassDefFoundError", "ClassNotFoundException"))
    if not hit:
        return None
    depth, link, _ = hit
    msg = link.message or ""
    if _COULD_NOT_INIT_RE.search(msg) or _JEP320_RE.search(msg):
        return None
    if _JAVAX_JAKARTA_RE.search(msg) and (_JAKARTA_CONTEXT_RE.search(sig.all_frames_text()) or "jakarta." in sig.all_frames_text()):
        return None
    cls_hint = msg.strip().split()[0].replace("/", ".") if msg.strip() else ""
    return Match(
        confidence="medium",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={"class_name": cls_hint},
        depth=depth,
    )


def _match_unsupported_class_ver(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("UnsupportedClassVersionError",), _UNSUPPORTED_VER_RE)
    if not hit:
        return None
    depth, link, m = hit
    compiled_major = int(m.group(1)) if m else 0
    runtime_major = int(m.group(3)) if m else 0
    compiled_java = compiled_major - 44 if compiled_major >= 49 else compiled_major
    runtime_java = runtime_major - 44 if runtime_major >= 49 else runtime_major
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={
            "compiled_major": compiled_major,
            "compiled_java": compiled_java,
            "runtime_major": runtime_major,
            "runtime_java": runtime_java,
        },
        depth=depth,
    )


def _match_abstract_method(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("AbstractMethodError", "IncompatibleClassChangeError"))
    if not hit:
        return None
    depth, link, _ = hit
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={},
        depth=depth,
    )


def _match_classloader_cce(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("ClassCastException",), _SAME_CLASS_CCE_RE)
    if not hit:
        return None
    depth, link, m = hit
    cls = m.group(1) if m else ""
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={"class_name": cls},
        depth=depth,
    )


def _match_loader_constraint(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("LinkageError",), re.compile(r"loader constraint violation", re.IGNORECASE))
    if not hit:
        return None
    depth, link, _ = hit
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={},
        depth=depth,
    )


def _match_inaccessible_module(sig: Signals) -> Optional[Match]:
    hit = find_exception_match(sig, ("InaccessibleObjectException", "IllegalAccessError"))
    if not hit:
        return None
    depth, link, _ = hit
    if not re.search(r'does not "(?:opens|open|exports)|does not (?:opens|open|export)', link.message or ""):
        return None
    om = _OPENS_RE.search(link.message or "")
    flag = f"--add-opens {om.group(1)}/{om.group(2)}=ALL-UNNAMED" if om else "--add-opens <module>/<package>=ALL-UNNAMED"
    return Match(
        confidence="high",
        evidence=quote_evidence(f"{link.exc_class}: {link.message}"),
        extracted={"add_opens": flag},
        depth=depth,
    )


def _match_slf4j_conflict(sig: Signals) -> Optional[Match]:
    m = _SLF4J_RE.search(sig.raw_text)
    if not m:
        return None
    line = next((ln.strip() for ln in sig.raw_text.splitlines() if m.group(1) in ln), m.group(1))
    return Match(
        confidence="high",
        evidence=quote_evidence(line),
        extracted={"slf4j_signal": m.group(1)},
        depth=1,
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="LINK-001",
        title="Dependency version clash (NoSuchMethodError / NoSuchFieldError)",
        category="linkage",
        match=_match_nsme_nsfe,
        explanation=(
            "Code was compiled against a version of a class containing a method or field signature "
            "that is missing in the version loaded at runtime. This almost always happens when two incompatible "
            "versions of the same library exist on the classpath or inside a WAR/fat-jar."
        ),
        confirm=(
            "Run triage_which_jar and triage_member_check on the deployed artifact/lib directory to see which jar wins and which lacks the member.",
            "Run triage_dependency_path in the git repo to see which transitive dependency pulled in the older version.",
        ),
        refute=("Only a single matching version of the library exists and its class file contains the exact descriptor.",),
        next_steps=(
            "Run triage_which_jar and triage_member_check on the deployed WAR, EAR or lib folder to see which copy lacks the member.",
            "Run triage_dependency_path on the repo for that artifact, then exclude the conflicting version or pin it in dependencyManagement.",
        ),
        tools=("triage_which_jar", "triage_member_check", "triage_dependency_path"),
        live=("appserver_list_deployments",),
        signature_hint="NoSuchMethodError / NoSuchFieldError",
        aliases=("NoSuchMethodError", "NoSuchFieldError", "LINK-001"),
    ),
    Rule(
        id="LINK-002",
        title="Previous static initializer failure (Could not initialize class)",
        category="linkage",
        match=_match_could_not_init,
        explanation=(
            "The JVM marks a class as erroneous after its static initializer (`<clinit>`) failed on an earlier call, "
            "causing every later reference to throw `NoClassDefFoundError: Could not initialize class X`. "
            "The real root cause is the earlier `ExceptionInInitializerError`."
        ),
        confirm=("Search earlier in the same log for `ExceptionInInitializerError` naming the same class.",),
        refute=("The failure was the initial class load and no `<clinit>` block exists.",),
        next_steps=(
            "Scan the start of the log file with triage_scan_log to inspect the first `ExceptionInInitializerError`.",
            "Inspect static fields and static initializer blocks in the named class.",
        ),
        tools=("triage_scan_log", "triage_map_source"),
        live=("appserver_search_log",),
        signature_hint="NoClassDefFoundError: Could not initialize class X",
        aliases=("Could not initialize class", "ExceptionInInitializerError", "LINK-002"),
    ),
    Rule(
        id="LINK-003",
        title="javax to jakarta EE namespace mismatch",
        category="linkage",
        match=_match_javax_jakarta,
        explanation=(
            "A library expecting `javax.*` EE packages is running on Spring Boot 3, Spring 6, Tomcat 10+, "
            "or Jakarta EE 9+, where those packages moved to `jakarta.*`."
        ),
        confirm=("Check pom.xml / dependency tree for older libraries targeting Java EE 8 / Spring Boot 2.",),
        refute=("The runtime container is Tomcat 9 / Spring Boot 2 and the jar truly was omitted.",),
        next_steps=(
            "Upgrade the failing library to a Jakarta-compatible release.",
            "Run triage_dependency_path to locate which dependency still imports `javax.servlet`/`javax.persistence`.",
        ),
        tools=("triage_dependency_path", "triage_which_jar"),
        live=("appserver_list_deployments",),
        signature_hint="NoClassDefFoundError/ClassNotFoundException for javax.servlet/persistence/validation on Jakarta stack",
        aliases=("javax.servlet", "jakarta", "LINK-003"),
    ),
    Rule(
        id="LINK-004",
        title="Java EE module removed from JDK 11+ (JEP 320)",
        category="linkage",
        match=_match_jep320,
        explanation=(
            "Packages such as `javax.xml.bind` (JAXB), `javax.activation`, `javax.xml.ws`, and `javax.annotation.PostConstruct` "
            "were removed from the standard JDK in Java 11 and must be added explicitly as Maven/Gradle dependencies."
        ),
        confirm=("Check Java runtime version >= 11 and verify JAXB/Jakarta XML Bind API+impl are missing from dependencies.",),
        refute=("Running on Java 8.",),
        next_steps=(
            "Add `jakarta.xml.bind:jakarta.xml.bind-api` (or `javax.xml.bind:jaxb-api` + runtime) to the build.",
            "Run triage_class_version on the runtime artifacts if migrating JDK versions.",
        ),
        tools=("triage_dependency_path",),
        live=("jvm_system_properties", "appserver_jvm_options"),
        signature_hint="ClassNotFoundException/NoClassDefFoundError for javax.xml.bind / javax.activation / PostConstruct",
        aliases=("javax.xml.bind", "JAXB", "JEP 320", "LINK-004"),
    ),
    Rule(
        id="LINK-005",
        title="Missing class on runtime classpath (ClassNotFoundException / NoClassDefFoundError)",
        category="linkage",
        match=_match_other_cnfe,
        explanation=(
            "The named class could not be found on the runtime class loader's classpath. "
            "Common causes are `provided`/`test` Maven scope mistakes, missing transitive dependencies, "
            "or class-loader isolation in an application server."
        ),
        confirm=("Run triage_which_jar on the deployed WAR/lib directory for the missing class.",),
        refute=("The class is present in an earlier static-initializer failure (LINK-002).",),
        next_steps=(
            "Run triage_which_jar on the deployed artifact to check whether any jar holds the class.",
            "Run triage_dependency_path on the owning artifact and check `<scope>provided</scope>`.",
        ),
        tools=("triage_which_jar", "triage_dependency_path"),
        live=("appserver_list_deployments",),
        signature_hint="ClassNotFoundException / NoClassDefFoundError",
        aliases=("ClassNotFoundException", "NoClassDefFoundError", "LINK-005"),
    ),
    Rule(
        id="LINK-006",
        title="Bytecode compiled for a newer Java version (UnsupportedClassVersionError)",
        category="linkage",
        match=_match_unsupported_class_ver,
        explanation=(
            "A class file was compiled with a newer JDK `--release`/`target` bytecode version than the JVM running it supports "
            "(Java major version = class version - 44: 52=Java 8, 55=11, 61=17, 65=21, 69=25)."
        ),
        confirm=("Run triage_class_version on the jar/classes directory to find which artifact introduced the higher major version.",),
        refute=("Runtime JAVA_HOME is actually the intended newer JDK.",),
        next_steps=(
            "Run triage_class_version on the WAR, jar or classes folder to find the jar compiled for the newer Java.",
            "Either run the server on the newer JDK or downgrade the dependency / set `--release` in the build.",
        ),
        tools=("triage_class_version", "triage_which_jar"),
        live=("jvm_system_properties", "appserver_jvm_options"),
        signature_hint="UnsupportedClassVersionError: class file version N.0 ... up to M.0",
        aliases=("UnsupportedClassVersionError", "class file version", "LINK-006"),
    ),
    Rule(
        id="LINK-007",
        title="Binary incompatibility across library versions (AbstractMethodError / IncompatibleClassChangeError)",
        category="linkage",
        match=_match_abstract_method,
        explanation=(
            "An implementation class loaded at runtime was compiled against an older interface or superclass contract, "
            "missing newly added abstract methods or changed method kinds (classic in old JDBC drivers or mixed Spring/SLF4J modules)."
        ),
        confirm=("Run triage_duplicate_classes and triage_which_jar across the deployed libs.",),
        refute=("Only one aligned BOM version is present.",),
        next_steps=(
            "Run triage_duplicate_classes on the deployed artifact to find split or old jars.",
            "Upgrade the JDBC driver or align framework BOM versions.",
        ),
        tools=("triage_duplicate_classes", "triage_which_jar"),
        live=("appserver_list_deployments",),
        signature_hint="AbstractMethodError / IncompatibleClassChangeError",
        aliases=("AbstractMethodError", "IncompatibleClassChangeError", "LINK-007"),
    ),
    Rule(
        id="LINK-008",
        title="Duplicate class loaded by two different class loaders (ClassCastException)",
        category="linkage",
        match=_match_classloader_cce,
        explanation=(
            "The JVM treats the same class name loaded by two distinct ClassLoaders as incompatible types. "
            "Common causes are Spring Boot DevTools `RestartClassLoader`, parent-first vs child-first server delegation, "
            "or placing the same jar in both the app server shared lib and `WEB-INF/lib`."
        ),
        confirm=("Inspect the error message for two loader names on the same class name and run triage_which_jar.",),
        refute=("The left and right class names in `cannot be cast to` are actually different types.",),
        next_steps=(
            "Run triage_which_jar to check whether the class exists in both server libs and application libs.",
            "Remove duplicate jars or disable `spring-boot-devtools` in non-dev environments.",
        ),
        tools=("triage_which_jar", "triage_duplicate_classes"),
        live=("appserver_list_deployments", "appserver_read_config"),
        signature_hint="ClassCastException: class X cannot be cast to class X (same class name, different loaders)",
        aliases=("RestartClassLoader", "ParentLastClassLoader", "LINK-008"),
    ),
    Rule(
        id="LINK-009",
        title="Link-time class loader constraint violation (LinkageError)",
        category="linkage",
        match=_match_loader_constraint,
        explanation=(
            "Two class loaders loaded different `Class` instances for the same type name and crossed a method signature boundary, "
            "violating JVM loader constraints."
        ),
        confirm=("Run triage_which_jar on the conflicting type name across server and application libs.",),
        refute=("Only one class loader can see the class.",),
        next_steps=(
            "Run triage_which_jar and mark server-provided APIs as `provided` scope in the build.",
        ),
        tools=("triage_which_jar", "triage_duplicate_classes"),
        live=("appserver_list_deployments",),
        signature_hint="LinkageError: loader constraint violation",
        aliases=("loader constraint violation", "LinkageError", "LINK-009"),
    ),
    Rule(
        id="LINK-010",
        title="JDK 16+ strong module encapsulation (--add-opens / --add-exports needed)",
        category="linkage",
        match=_match_inaccessible_module,
        explanation=(
            "An older library uses deep reflection into JDK internals blocked by strong module encapsulation in Java 16+. "
            "The long-term fix is upgrading the library; a temporary workaround is adding `--add-opens` for the named module/package."
        ),
        confirm=("Verify JVM version >= 16 and check the exact module/package in the exception message.",),
        refute=("A security manager or OS permission error instead of a JPMS module message.",),
        next_steps=(
            "Upgrade the reflecting library (from the top stack frame) to a JDK 17/21-ready version.",
            "Temporary workaround: pass the extracted `--add-opens <module>/<package>=ALL-UNNAMED` flag to the JVM.",
        ),
        tools=("triage_parse_stack", "triage_dependency_path"),
        live=("appserver_jvm_options", "jvm_flags"),
        signature_hint='InaccessibleObjectException: does not "opens <pkg>" to unnamed module',
        aliases=("InaccessibleObjectException", "IllegalAccessError", "LINK-010"),
    ),
    Rule(
        id="LINK-011",
        title="SLF4J / logging binding conflict",
        category="linkage",
        match=_match_slf4j_conflict,
        explanation=(
            "Multiple SLF4J implementations, incompatible SLF4J 1.x vs 2.x bindings, or a circular SLF4J <-> Log4j bridge loop "
            "were detected on the classpath."
        ),
        confirm=("Inspect the SLF4J warning lines at startup and check `triage_dependency_path` for `slf4j-` artifacts.",),
        refute=("Intended multi-framework routing without conflicting jars.",),
        next_steps=(
            "Run triage_dependency_path for `slf4j` and exclude duplicate bindings (`slf4j-log4j12`, `logback-classic`, `log4j-slf4j-impl`).",
        ),
        tools=("triage_dependency_path", "triage_duplicate_classes"),
        live=("appserver_list_deployments",),
        signature_hint="Multiple SLF4J bindings / StaticLoggerBinder / log4j-over-slf4j loop",
        aliases=("SLF4J", "StaticLoggerBinder", "LINK-011"),
    ),
)
