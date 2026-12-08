"""
MCP playbook prompts for structured Java incident triage workflows.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from java_incident_triage_mcp.context import TriageContext


def register_prompts(mcp: "FastMCP", ctx: "TriageContext") -> None:
    """Register the 6 offline triage MCP prompts."""
    _ = ctx

    @mcp.prompt(
        name="triage_from_stack_trace",
        description="Step-by-step workflow to diagnose a Java stack trace offline and map it to commits.",
    )
    def triage_from_stack_trace(stack_trace: str = "<paste stack trace>", repo_path: str = "<repo path>") -> str:
        return (
            "Follow this numbered offline triage plan:\n"
            f"1. Run `triage_incident(evidence={stack_trace!r}, repo_path={repo_path!r})` (add `deployed_ref` if known).\n"
            "2. Review the root-cause link (`Caused by:` bottom non-suppressed frame) and `triage_map_source` snippet.\n"
            "3. Inspect `triage_blame` and `triage_suspect_commits` for recent changes near the root-cause line.\n"
            "4. If the verdict is `LINK-*`, provide `search_path` (WAR/lib) to `triage_which_jar` / `triage_member_check`.\n"
            "5. If live variable state or runtime heap/thread telemetry is needed, switch to `appserver-mcp` (`jdwp_plan_from_stacktrace`, `appserver_exception_summary`).\n"
            "6. Finish with `triage_report(save=True)`."
        )

    @mcp.prompt(
        name="triage_linkage_error",
        description="Workflow for NoSuchMethodError, ClassNotFoundException, UnsupportedClassVersionError, and classloader conflicts.",
    )
    def triage_linkage_error(
        evidence: str = "<paste linkage error>",
        search_path: str = "<WAR/fat-jar or lib dir>",
        repo_path: str = "<repo path>",
    ) -> str:
        return (
            "Follow this linkage-error diagnosis workflow:\n"
            f"1. Call `triage_classify(evidence={evidence!r})` to extract the failing class and member signature or bytecode versions.\n"
            f"2. Call `triage_which_jar(class_name=..., search_path={search_path!r})` to see every copy and Maven `pom.properties` version.\n"
            f"3. Call `triage_member_check(class_name=..., member=..., search_path={search_path!r})` (or `triage_class_version` for UnsupportedClassVersionError).\n"
            f"4. Call `triage_duplicate_classes(search_path={search_path!r})` and `triage_dependency_path(repo_path={repo_path!r}, artifact=...)` to find why two versions were pulled.\n"
            "5. Use `appserver-mcp` (`appserver_list_deployments`, `jvm_system_properties`) only if you need to check which artifact/JDK is actually running on the host."
        )

    @mcp.prompt(
        name="triage_out_of_memory",
        description="Workflow for OutOfMemoryError (Heap, Metaspace, Direct, Native Thread), container OOMKill, and GC leaks.",
    )
    def triage_out_of_memory(
        evidence: str = "<log or hs_err path>",
        gc_log_path: str = "<optional gc.log path>",
    ) -> str:
        return (
            "Follow this memory-exhaustion triage workflow:\n"
            f"1. Call `triage_classify(evidence={evidence!r})` to identify the exact OOM subtype (`MEM-001..MEM-010`).\n"
            f"2. If GC logs exist, call `triage_gc_log(evidence={gc_log_path!r})` to check post-GC heap slope and back-to-back full GCs.\n"
            "3. If `OutOfMemoryError: unable to create native thread`, pair with `triage_thread_dump` to identify leaking thread pools.\n"
            "4. If an `hs_err_pid*.log` exists (`mmap`/`malloc` failure), call `triage_hs_err`.\n"
            "5. Switch to `appserver-mcp` for live heap/metaspace dominators: `jvm_heap_summary`, `jvm_class_histogram`, `jvm_native_memory`, `jvm_flags`."
        )

    @mcp.prompt(
        name="triage_pool_exhaustion",
        description="Workflow for HikariCP/Tomcat/DBCP2/WebLogic/WebSphere datasource exhaustion and blocked worker threads.",
    )
    def triage_pool_exhaustion(
        log_path: str = "<app log path>",
        thread_dump_path: str = "<thread dump path>",
        repo_path: str = "<repo path>",
    ) -> str:
        return (
            "Follow this pool-exhaustion triage workflow:\n"
            f"1. Call `triage_scan_log(evidence={log_path!r})` to check pool timeouts (`DB-001..DB-006`) and Hikari leak warnings.\n"
            f"2. Call `triage_thread_dump(evidence={thread_dump_path!r})` to see blocked threads, lock owners, and slow JDBC stacks.\n"
            f"3. Call `triage_map_source(stack_trace=..., repo_path={repo_path!r})` on slow DAO/service methods (look for HTTP calls or unclosed connections inside `@Transactional`).\n"
            "4. Switch to `appserver-mcp` (`appserver_datasources`, `jvm_thread_dump`, `jvm_hot_threads`) to inspect live pool sizes and active DB queries."
        )

    @mcp.prompt(
        name="triage_startup_failure",
        description="Workflow for Spring Boot FailureAnalyzer blocks, Tomcat listener failures, missing beans, and config errors.",
    )
    def triage_startup_failure(log_path: str = "<startup log path>", repo_path: str = "<repo path>") -> str:
        return (
            "Follow this startup-failure triage workflow:\n"
            f"1. Call `triage_classify(evidence={log_path!r})` to parse `APPLICATION FAILED TO START` (`Description:` / `Action:`) or `BOOT-*` / `SPR-*` causes.\n"
            f"2. Call `triage_scan_log(evidence={log_path!r})` to uncover the first exception before `One or more listeners failed to start`.\n"
            f"3. Call `triage_map_source` and `triage_suspect_commits(repo_path={repo_path!r}, stack_trace=...)` on missing bean or placeholder references.\n"
            "4. Switch to `appserver-mcp` (`appserver_read_config`, `appserver_jvm_options`) to compare live server config with git."
        )

    @mcp.prompt(
        name="triage_regression_after_deploy",
        description="Workflow when 'it broke right after the deploy': compare log windows and rank commits between refs.",
    )
    def triage_regression_after_deploy(
        before_or_full_log: str = "<log path>",
        split_at: str = "<deploy ISO timestamp>",
        repo_path: str = "<repo path>",
        deployed_ref: str = "<git tag/SHA>",
    ) -> str:
        return (
            "Follow this post-deploy regression triage workflow:\n"
            f"1. Call `triage_compare_logs(before={before_or_full_log!r}, split_at={split_at!r})` to isolate new and >=3x grown exceptions.\n"
            f"2. Call `triage_incident(evidence=..., repo_path={repo_path!r}, deployed_ref={deployed_ref!r})` on the top new exception.\n"
            "3. Inspect `triage_suspect_commits` and check for `⚠️ Working-tree line differs` or linkage clashes across new dependencies.\n"
            "4. Switch to `appserver-mcp` (`appserver_list_deployments`, `appserver_health_signals`) to verify the live deployed artifact, then call `triage_report(save=True)`."
        )
