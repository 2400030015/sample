"""Structural investigator: sink location, call-graph discovery, path tracing, and light taint."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from triagelens.index.parser import ClassInfo, CodeIndex, FieldInfo, FileIndex, MethodInfo
from triagelens.models import Finding, RelatedFile, ScannerRule


@dataclass
class InvestigationContext:
    finding: Finding
    rule: Optional[ScannerRule]
    index: CodeIndex
    flagged_file: Optional[FileIndex]
    flagged_class: Optional[ClassInfo]
    flagged_methods: list[MethodInfo]
    flagged_field: Optional[FieldInfo]
    scanner_location_verified: bool
    scanner_location_note: str
    call_graph: dict[str, set[str]]          # caller_fqn -> set[callee_fqn]
    reverse_graph: dict[str, set[str]]       # callee_fqn -> set[caller_fqn]
    execution_paths: list[list[str]]         # entry_fqn -> ... -> target_fqn
    entry_methods: list[MethodInfo]
    related_files: list[RelatedFile]
    distractor_files: list[str]
    tainted_params: list[str]
    all_methods_on_paths: list[MethodInfo]
    external_unknown_imports: list[tuple[str, str]]  # (file, import_raw)
    unresolved_interfaces: list[tuple[str, str]]     # (interface_name, used_in_file)
    runtime_toggles: list[dict[str, str]] = field(default_factory=list)
    snapshot_dir: Optional[Path] = None


def _match_sink_in_text(cwe: str, text: str) -> bool:
    patterns_by_cwe = {
        "89": [r"jdbcTemplate\.", r"\bStatement\b", r"executeQuery", r"executeUpdate", r"StringBuilder", r"\.query\(", r"\.update\("],
        "862": [r"jdbcTemplate\.", r"@Repository", r"\.query", r"\.update", r"find[A-Z]\w*\(", r"mark[A-Z]\w*\("],
        "285": [r"jdbcTemplate\.", r"\.update\(", r"WHERE\s+.*=\s*\?"],
        "22": [r"Files\.", r"FileInputStream", r"new\s+File\(", r"Paths\.get"],
        "79": [r"StringBuilder", r"\.append\(", r"ResponseEntity", r"getWriter\(\)", r"text/html", r"TEXT_HTML"],
        "601": [r"sendRedirect", r"redirect:", r"Location"],
        "306": [r"@(Post|Get|Put|Delete|Request)Mapping", r"ResponseEntity"],
        "434": [r"Files\.write", r"Files\.copy", r"transferTo", r"StandardOpenOption"],
        "532": [r"\blog\.(info|debug|warn|error|trace)\("],
        "798": [r"setPassword", r"PASSWORD", r"SECRET", r"TOKEN", r"KEY", r"Authorization"],
    }
    pats = patterns_by_cwe.get(cwe, [])
    if not pats:
        return True
    return any(re.search(p, text, re.IGNORECASE) for p in pats)


def _resolve_field_types(cls: ClassInfo) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for f in cls.fields:
        base_type = f.field_type.split("<")[0].strip()
        mapping[f.name] = base_type
    for m in cls.methods:
        if m.is_constructor:
            for p in m.params:
                base_type = p.param_type.split("<")[0].strip()
                mapping[p.name] = base_type
    return mapping


def _build_call_graph(index: CodeIndex) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    call_graph: dict[str, set[str]] = {}
    reverse_graph: dict[str, set[str]] = {}

    # Map simple method name -> list of MethodInfo for fuzzy fallback when receiver is a local var
    methods_by_name: dict[str, list[MethodInfo]] = {}
    for cls in index.classes_by_name.values():
        for m in cls.methods:
            methods_by_name.setdefault(m.name, []).append(m)

    for cls in index.classes_by_name.values():
        field_types = _resolve_field_types(cls)
        for m in cls.methods:
            caller = m.fqn
            call_graph.setdefault(caller, set())
            param_types = {p.name: p.param_type.split("<")[0].strip() for p in m.params}

            for call in m.calls:
                targets: list[MethodInfo] = []
                recv = call.receiver
                if recv is None or recv == "this":
                    targets.extend(index.methods_by_fqn.get(f"{cls.name}.{call.method_name}", []))
                else:
                    # Static call ClassName.method or field.method
                    recv_root = recv.split(".")[0].split("(")[0].strip()
                    target_cls_name = field_types.get(recv_root) or param_types.get(recv_root) or recv_root
                    if target_cls_name in index.classes_by_name:
                        targets.extend(index.methods_by_fqn.get(f"{target_cls_name}.{call.method_name}", []))
                    else:
                        # Check chained call like post.body() or repository.find(...)
                        for cand in methods_by_name.get(call.method_name, []):
                            if cand.class_name != cls.name and len(methods_by_name.get(call.method_name, [])) == 1:
                                targets.append(cand)

                for t in targets:
                    call_graph[caller].add(t.fqn)
                    reverse_graph.setdefault(t.fqn, set()).add(caller)

            # Also check constructor/bean calls inside @Bean methods (e.g. new DeviceTokenFilter(verifier))
            for other_cls in index.classes_by_name.values():
                if other_cls.name != cls.name and re.search(rf"\bnew\s+{re.escape(other_cls.name)}\s*\(", m.body_text):
                    for om in other_cls.methods:
                        if om.is_entry_point or om.is_constructor:
                            call_graph[caller].add(om.fqn)
                            reverse_graph.setdefault(om.fqn, set()).add(caller)

    return call_graph, reverse_graph


def _find_paths_to_targets(
    index: CodeIndex,
    call_graph: dict[str, set[str]],
    entry_fqns: list[str],
    target_fqns: set[str],
) -> list[list[str]]:
    paths: list[list[str]] = []

    for entry in sorted(set(entry_fqns)):
        queue: deque[list[str]] = deque([[entry]])
        while queue:
            path = queue.popleft()
            cur = path[-1]
            if cur in target_fqns:
                paths.append(path)
                continue
            if len(path) >= 8:
                continue
            for nxt in sorted(call_graph.get(cur, set())):
                if nxt not in path:
                    queue.append(path + [nxt])

    # Sort deterministically
    paths.sort(key=lambda p: (len(p), "->".join(p)))
    return paths


def _extract_tainted_params(entry_methods: list[MethodInfo]) -> list[str]:
    tainted: list[str] = []
    for em in entry_methods:
        for p in em.params:
            ann_names = {a.name for a in p.annotations}
            if ann_names & {"PathVariable", "RequestParam", "RequestBody", "RequestHeader"}:
                tainted.append(f"{em.fqn}:{p.name}")
            elif p.param_type in ("String", "MultipartFile") or "Request" in p.param_type:
                tainted.append(f"{em.fqn}:{p.name}")
    return sorted(set(tainted))


def _detect_runtime_toggles(index: CodeIndex) -> list[dict[str, str]]:
    toggles: list[dict[str, str]] = []
    for fi in index.files.values():
        for cls in fi.classes:
            for ann in cls.annotations:
                if ann.name == "ConditionalOnProperty":
                    toggles.append({
                        "kind": "ConditionalOnProperty",
                        "file": fi.file,
                        "class": cls.name,
                        "args": ann.args_text,
                        "line": str(ann.line),
                    })
                elif ann.name == "Profile":
                    toggles.append({
                        "kind": "Profile",
                        "file": fi.file,
                        "class": cls.name,
                        "args": ann.args_text,
                        "line": str(ann.line),
                    })
        for vp in fi.value_props:
            if not vp.has_default:
                toggles.append({
                    "kind": "ValueNoDefault",
                    "file": fi.file,
                    "property": vp.property_name,
                    "target": vp.target_name,
                    "line": str(vp.line),
                })
    return toggles


def investigate_structure(
    finding: Finding,
    rule: Optional[ScannerRule],
    index: CodeIndex,
    snapshot_dir: Optional[Path] = None,
) -> InvestigationContext:
    flagged_file = index.get_file(finding.file_name)
    flagged_class: Optional[ClassInfo] = None
    flagged_methods: list[MethodInfo] = []
    flagged_field: Optional[FieldInfo] = None
    loc_verified = False
    loc_note = "Flagged file not found in snapshot."

    if flagged_file is not None:
        total_lines = len(flagged_file.lines)
        if 1 <= finding.start_line <= finding.end_line <= total_lines:
            snippet = "\n".join(flagged_file.lines[finding.start_line - 1 : finding.end_line])
            for cls in flagged_file.classes:
                if cls.start_line <= finding.start_line <= cls.end_line:
                    flagged_class = cls
                for m in cls.methods:
                    if m.start_line <= finding.end_line and m.end_line >= finding.start_line:
                        flagged_methods.append(m)
                for f in cls.fields:
                    if finding.start_line <= f.line <= finding.end_line:
                        flagged_field = f

            # If flagged on a field (e.g. credential constant), include methods in the same class using that field
            if flagged_field is not None and not flagged_methods and flagged_class is not None:
                for m in flagged_class.methods:
                    if re.search(rf"\b{re.escape(flagged_field.name)}\b", m.body_text):
                        flagged_methods.append(m)

            sink_check_text = snippet
            if flagged_methods:
                sink_check_text += "\n" + "\n".join(m.body_text for m in flagged_methods)
            if _match_sink_in_text(finding.primary_cwe, sink_check_text):
                loc_verified = True
                loc_note = f"Verified {flagged_file.file} lines {finding.start_line}-{finding.end_line} contain matching sink."
            else:
                loc_verified = False
                loc_note = f"Scanner location {flagged_file.file}:{finding.start_line}-{finding.end_line} exists but no matching rule sink was found."
        else:
            loc_note = f"Line range {finding.start_line}-{finding.end_line} out of bounds for {flagged_file.file} ({total_lines} lines)."

    call_graph, reverse_graph = _build_call_graph(index)

    # Identify all entry points in the snapshot
    entry_methods: list[MethodInfo] = []
    for cls in index.classes_by_name.values():
        for m in cls.methods:
            if m.is_entry_point:
                entry_methods.append(m)

    target_fqns = {m.fqn for m in flagged_methods}
    entry_fqns = [m.fqn for m in entry_methods]
    execution_paths = _find_paths_to_targets(index, call_graph, entry_fqns, target_fqns)

    # If flagged method itself is an entry point (e.g. LoginController.login)
    for fm in flagged_methods:
        if fm.is_entry_point and [fm.fqn] not in execution_paths:
            execution_paths.insert(0, [fm.fqn])

    # Collect all methods reachable on paths + downstream from path methods + upstream callers
    visited_fqns: set[str] = set()
    for p in execution_paths:
        visited_fqns.update(p)

    # Also walk UP from target_fqns in reverse_graph (in case no entry annotation exists)
    up_queue: deque[str] = deque(target_fqns)
    while up_queue:
        cur = up_queue.popleft()
        if cur in visited_fqns:
            continue
        visited_fqns.add(cur)
        for caller in reverse_graph.get(cur, set()):
            if caller not in visited_fqns:
                up_queue.append(caller)

    # Walk DOWN from all visited methods to discover validators/policies/mappers/helpers
    down_queue: deque[str] = deque(visited_fqns)
    while down_queue:
        cur = down_queue.popleft()
        for callee in call_graph.get(cur, set()):
            if callee not in visited_fqns:
                visited_fqns.add(callee)
                down_queue.append(callee)

    # Map visited FQNs to files & reasons
    related_map: dict[str, str] = {}
    flagged_rel = flagged_file.file if flagged_file else finding.file_name

    fqn_to_method: dict[str, MethodInfo] = {}
    for mlist in index.methods_by_fqn.values():
        for m in mlist:
            fqn_to_method[m.fqn] = m

    for fqn in sorted(visited_fqns):
        m = fqn_to_method.get(fqn)
        if not m:
            continue
        if m.file == flagged_rel:
            continue
        if m.is_entry_point:
            related_map[m.file] = f"Entry point ({m.fqn}) reaching flagged code"
        elif any(fqn in p for p in execution_paths):
            related_map.setdefault(m.file, f"Intermediate service/component ({m.fqn}) on execution path")
        else:
            related_map.setdefault(m.file, f"Helper/control ({m.fqn}) invoked from execution path")

    # Include security/filter/web config classes and classes referenced by imports or fields of related classes
    for fi in index.files.values():
        if fi.file == flagged_rel or fi.file in related_map:
            continue
        for cls in fi.classes:
            cls_anns = {a.name for a in cls.annotations}
            is_sec_cfg = "Configuration" in cls_anns and (
                "SecurityFilterChain" in fi.text
                or "FilterRegistrationBean" in fi.text
                or "WebMvcConfigurer" in fi.text
                or "ConfigurationProperties" in cls_anns
                or any(m.name == "markupSanitizer" for m in cls.methods)
            )
            is_filter = any("Filter" in (cls.superclass or "") or "Filter" in i for i in cls.interfaces)
            if is_sec_cfg:
                related_map[fi.file] = f"Configuration class ({cls.name}) defining security/web wiring"
            elif is_filter:
                related_map[fi.file] = f"Servlet filter ({cls.name}) intercepting HTTP requests"

    # Also follow constructor/field type references from already-related or flagged files (1 hop)
    active_files = set(related_map.keys()) | ({flagged_rel} if flagged_file else set())
    for fname in list(active_files):
        fi = index.files.get(fname)
        if not fi:
            continue
        for cls in fi.classes:
            ref_types = {f.field_type.split("<")[0].strip() for f in cls.fields}
            for m in cls.methods:
                for p in m.params:
                    ref_types.add(p.param_type.split("<")[0].strip())
                ref_types.add(m.return_type.split("<")[0].strip())
            for imp in fi.imports:
                if imp.is_local:
                    ref_types.add(imp.symbol)
            for rt in ref_types:
                target_cls = index.classes_by_name.get(rt)
                if target_cls and target_cls.file != flagged_rel and target_cls.file not in related_map:
                    kind_label = "Interface" if target_cls.kind == "interface" else "Referenced type"
                    related_map[target_cls.file] = f"{kind_label} ({target_cls.name}) referenced by {cls.name}"

    related_files = [RelatedFile(file=k, reason=related_map[k]) for k in sorted(related_map.keys())]
    distractor_files = sorted(
        f for f in index.files.keys() if f != flagged_rel and f not in related_map
    )

    all_methods_on_paths = [
        fqn_to_method[fqn] for fqn in sorted(visited_fqns) if fqn in fqn_to_method
    ]
    tainted_params = _extract_tainted_params([m for m in all_methods_on_paths if m.is_entry_point] or entry_methods)

    # Collect external unknown imports used by files on the path
    active_after_expand = set(related_map.keys()) | ({flagged_rel} if flagged_file else set())
    ext_imports: list[tuple[str, str]] = []
    for fname in sorted(active_after_expand):
        fi = index.files.get(fname)
        if not fi:
            continue
        for imp in fi.imports:
            if imp.is_external_unknown:
                ext_imports.append((fi.file, imp.raw))

    # Collect interfaces referenced on active files with no implementation in snapshot
    unresolved_ifaces: list[tuple[str, str]] = []
    for fname in sorted(active_after_expand):
        fi = index.files.get(fname)
        if not fi:
            continue
        for cls in fi.classes:
            for f in cls.fields:
                ftype = f.field_type.split("<")[0].strip()
                if ftype in index.interfaces and ftype not in index.implemented_interfaces:
                    unresolved_ifaces.append((ftype, fi.file))
            for m in cls.methods:
                for p in m.params:
                    ptype = p.param_type.split("<")[0].strip()
                    if ptype in index.interfaces and ptype not in index.implemented_interfaces:
                        unresolved_ifaces.append((ptype, fi.file))

    unresolved_ifaces = sorted(set(unresolved_ifaces))
    runtime_toggles = _detect_runtime_toggles(index)

    return InvestigationContext(
        finding=finding,
        rule=rule,
        index=index,
        flagged_file=flagged_file,
        flagged_class=flagged_class,
        flagged_methods=flagged_methods,
        flagged_field=flagged_field,
        scanner_location_verified=loc_verified,
        scanner_location_note=loc_note,
        call_graph=call_graph,
        reverse_graph=reverse_graph,
        execution_paths=execution_paths,
        entry_methods=entry_methods,
        related_files=related_files,
        distractor_files=distractor_files,
        tainted_params=tainted_params,
        all_methods_on_paths=all_methods_on_paths,
        external_unknown_imports=ext_imports,
        unresolved_interfaces=unresolved_ifaces,
        runtime_toggles=runtime_toggles,
        snapshot_dir=snapshot_dir,
    )
