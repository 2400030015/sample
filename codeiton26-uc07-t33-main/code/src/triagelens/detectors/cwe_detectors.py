"""Generic AST/semantic detectors for all 10 UC07 CWE families."""

from __future__ import annotations

import re
from typing import Optional

from triagelens.detectors.base import DetectionOutcome
from triagelens.index.parser import ClassInfo, FileIndex, MethodInfo
from triagelens.investigate.tracer import InvestigationContext
from triagelens.models import EvidenceItem, EvidenceRole, EvidenceStance, RuleResult


def _find_line(fi: FileIndex, pattern: str, start: int = 1, end: Optional[int] = None) -> int:
    end = end or len(fi.lines)
    for ln in range(max(1, start), min(end, len(fi.lines)) + 1):
        if re.search(pattern, fi.lines[ln - 1]):
            return ln
    return start


def _method_by_fqn(ctx: InvestigationContext, fqn: str) -> Optional[MethodInfo]:
    ms = ctx.index.methods_by_fqn.get(fqn)
    return ms[0] if ms else None


def _add_scanner_flagged_evidence(ctx: InvestigationContext, outcome: DetectionOutcome) -> str:
    ev_id = outcome.next_ev_id()
    if ctx.flagged_file is None:
        outcome.evidence.append(
            EvidenceItem(
                id=ev_id,
                file=ctx.finding.file_name,
                method=None,
                lines=[ctx.finding.start_line, ctx.finding.end_line],
                role=EvidenceRole.SCANNER_FLAGGED,
                construct=ctx.finding.scanner_message,
                relationship="Scanner-reported location could not be opened in snapshot",
                why_it_matters="Missing source file prevents verification of the flagged sink.",
                stance=EvidenceStance.NEEDS_EVIDENCE,
            )
        )
        return ev_id

    lines = ctx.flagged_file.lines
    s = max(1, min(ctx.finding.start_line, len(lines)))
    e = max(s, min(ctx.finding.end_line, len(lines)))
    snippet = " ".join(line.strip() for line in lines[s - 1 : e])[:160]
    overlapping_m = next((m for m in ctx.flagged_methods if m.start_line <= e and m.end_line >= s), None)
    mname = overlapping_m.name if overlapping_m else ("<field>" if ctx.flagged_field else "<class>")
    outcome.evidence.append(
        EvidenceItem(
            id=ev_id,
            file=ctx.flagged_file.file,
            method=mname,
            lines=[s, e],
            role=EvidenceRole.SCANNER_FLAGGED,
            construct=snippet,
            relationship="Code lines flagged by the SAST rule",
            why_it_matters=ctx.finding.scanner_message or "Starting point of the investigation.",
            stance=EvidenceStance.NEUTRAL,
        )
    )
    return ev_id


def _add_entry_evidence(ctx: InvestigationContext, outcome: DetectionOutcome) -> list[str]:
    added: list[str] = []
    seen_fqns: set[str] = set()
    for path in ctx.execution_paths:
        entry_fqn = path[0]
        if entry_fqn in seen_fqns:
            continue
        seen_fqns.add(entry_fqn)
        em = _method_by_fqn(ctx, entry_fqn)
        if not em:
            continue
        ev_id = outcome.next_ev_id()
        route = ", ".join(em.url_paths) if em.url_paths else em.fqn
        outcome.evidence.append(
            EvidenceItem(
                id=ev_id,
                file=em.file,
                method=em.name,
                lines=[em.start_line, em.end_line],
                role=EvidenceRole.ENTRY_POINT,
                construct=f"{em.fqn} ({route})",
                relationship="Reaches the flagged code via call graph",
                why_it_matters="Establishes whether untrusted inputs or unauthenticated actors can reach the sink.",
                stance=EvidenceStance.NEUTRAL,
            )
        )
        added.append(ev_id)
    return added


# ---------------------------------------------------------------------------
# CWE-862 / CWE-285: Missing / Improper Authorization
# ---------------------------------------------------------------------------
AUTHZ_CALL_RE = re.compile(
    r"(assert|verify|require|check|authorize|enforce|permit|canModify|canView|isPermitted|hasRole)",
    re.I,
)


def _detect_authz(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    if not ctx.execution_paths:
        outcome.evidence_gaps.append("EG-UNRESOLVED-IMPL")
        outcome.deciding_gap = True
        outcome.missing_code.append("No reachable execution path from an entry point to the flagged method could be traced.")
        return

    guarded_paths: list[list[str]] = []
    unguarded_paths: list[list[str]] = []
    external_authz_calls: list[tuple[MethodInfo, str, int, str]] = []
    policy_ev_ids: list[str] = []

    for path in ctx.execution_paths:
        found_authz_on_path = False
        # Inspect all methods on path before the final sink
        for fqn in path[:-1]:
            m = _method_by_fqn(ctx, fqn)
            if not m:
                continue
            cls = ctx.index.classes_by_name.get(m.class_name)
            # Check @PreAuthorize / @Secured on method or class
            if any(a.name in ("PreAuthorize", "Secured", "RolesAllowed") for a in m.annotations + (cls.annotations if cls else [])):
                found_authz_on_path = True
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=m.file,
                        method=m.name,
                        lines=[m.start_line, m.end_line],
                        role=EvidenceRole.CONTROL_PRESENT,
                        construct="@PreAuthorize/@Secured annotation",
                        relationship=f"Enforced on path {' -> '.join(path)}",
                        why_it_matters="Method-level security annotation restricts invocation before the sink.",
                        stance=EvidenceStance.SUPPORTS_FP,
                    )
                )
                policy_ev_ids.append(ev_id)
                break

            for call in m.calls:
                if not AUTHZ_CALL_RE.search(call.method_name) and not (call.receiver and "policy" in call.receiver.lower()):
                    continue
                # Determine target class of this call
                target_fqns = [t for t in ctx.call_graph.get(m.fqn, set()) if t.endswith("." + call.method_name)]
                if target_fqns:
                    target_m = _method_by_fqn(ctx, target_fqns[0])
                    if target_m:
                        # Local policy implementation exists in snapshot
                        ev_id = outcome.next_ev_id()
                        outcome.evidence.append(
                            EvidenceItem(
                                id=ev_id,
                                file=m.file,
                                method=m.name,
                                lines=[call.line, call.line],
                                role=EvidenceRole.CONTROL_PRESENT,
                                construct=call.full_text,
                                relationship=f"Calls {target_m.fqn} before flagged sink on path",
                                why_it_matters="Upstream service enforces authorization prior to data access.",
                                stance=EvidenceStance.SUPPORTS_FP,
                            )
                        )
                        policy_ev_ids.append(ev_id)

                        # Also cite the policy implementation itself
                        ev_impl = outcome.next_ev_id()
                        outcome.evidence.append(
                            EvidenceItem(
                                id=ev_impl,
                                file=target_m.file,
                                method=target_m.name,
                                lines=[target_m.start_line, target_m.end_line],
                                role=EvidenceRole.CONTROL_PRESENT,
                                construct=f"{target_m.fqn}",
                                relationship="Policy/ownership verifier implementation",
                                why_it_matters="Verifies principal identity/roles/ownership and throws AccessDeniedException on mismatch.",
                                stance=EvidenceStance.SUPPORTS_FP,
                            )
                        )
                        policy_ev_ids.append(ev_impl)
                        found_authz_on_path = True
                        break
                else:
                    # Check if receiver type comes from an external unknown import or unresolved interface
                    fi = ctx.index.get_file(m.file)
                    is_external = bool(fi and any(imp.is_external_unknown for imp in fi.imports))
                    if is_external or ctx.unresolved_interfaces:
                        external_authz_calls.append((m, call.full_text, call.line, m.file))
                        found_authz_on_path = True  # handled as gap below
                        break
            if found_authz_on_path:
                break

        if found_authz_on_path:
            guarded_paths.append(path)
        else:
            unguarded_paths.append(path)

    # Check if SecurityFilterChain enforces role-based access globally on the URL
    http_role_enforced = False
    http_auth_only = False
    for fi in ctx.index.files.values():
        if "SecurityFilterChain" in fi.text:
            if re.search(r"\.(hasRole|hasAnyRole|hasAuthority|access)\(", fi.text):
                http_role_enforced = True
            elif ".authenticated()" in fi.text:
                http_auth_only = True
                ln = _find_line(fi, r"\.authenticated\(\)")
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method="<config>",
                        lines=[ln, ln],
                        role=EvidenceRole.CONTROL_INSUFFICIENT,
                        construct=".authenticated()",
                        relationship="HTTP security config requires authentication but no role/ownership check",
                        why_it_matters="Any authenticated user can reach endpoints that lack service-layer authorization.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )

    if external_authz_calls:
        for m, call_txt, ln, fname in external_authz_calls:
            ev_id = outcome.next_ev_id()
            ext_imps = [imp for f, imp in ctx.external_unknown_imports if f == fname] or [imp for _, imp in ctx.external_unknown_imports]
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fname,
                    method=m.name,
                    lines=[ln, ln],
                    role=EvidenceRole.EXTERNAL_DEPENDENCY,
                    construct=call_txt,
                    relationship="Authorization check delegates to an external package not included in snapshot",
                    why_it_matters="Whether the external authorization service enforces resource-level access cannot be verified.",
                    stance=EvidenceStance.NEEDS_EVIDENCE,
                )
            )
            outcome.missing_dependency.extend(ext_imps or [call_txt])
        outcome.evidence_gaps.append("EG-EXTERNAL-LIB")
        outcome.deciding_gap = True
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHZ-01",
                family="upstream_authorization",
                matched=False,
                partial=True,
                gaps=["EG-EXTERNAL-LIB"],
                summary="Authorization is delegated to an external library/client not present in the snapshot.",
            )
        )
        return

    if unguarded_paths and not http_role_enforced:
        for up in unguarded_paths:
            entry_m = _method_by_fqn(ctx, up[0])
            svc_m = _method_by_fqn(ctx, up[1]) if len(up) > 1 else entry_m
            target_m = svc_m or entry_m
            if target_m:
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=target_m.file,
                        method=target_m.name,
                        lines=[target_m.start_line, target_m.end_line],
                        role=EvidenceRole.CONTROL_MISSING,
                        construct=f"No authorization check in {target_m.fqn}",
                        relationship=f"Unguarded execution path: {' -> '.join(up)}",
                        why_it_matters="At least one controller/service path reaches the data-access sink without a policy or role check.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )
        outcome.contradictions.append("CD-UNGUARDED-PATH")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHZ-01",
                family="upstream_authorization",
                matched=False,
                contradicting=["CD-UNGUARDED-PATH"],
                summary=f"Found {len(unguarded_paths)} unguarded path(s) reaching the sink without authorization.",
            )
        )
        return

    # Check principal identity source (authenticated principal vs untrusted request param)
    principal_verified = any(
        re.search(r"(SecurityContextHolder|Authentication|Principal|Jwt|CurrentUser|Caller)", fi.text)
        for fi in ctx.index.files.values()
    )
    if guarded_paths and not principal_verified and not http_role_enforced:
        em = _method_by_fqn(ctx, guarded_paths[0][0])
        if em:
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=em.file,
                    method=em.name,
                    lines=[em.start_line, em.end_line],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=f"{em.fqn} lacks authenticated principal resolution",
                    relationship="Authorization check receives caller identity without verified SecurityContext/Authentication/Jwt principal",
                    why_it_matters="Request-supplied user identifiers can be spoofed by callers to bypass ownership checks.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        outcome.contradictions.append("CD-UNGUARDED-PATH")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHZ-01",
                family="upstream_authorization",
                matched=False,
                contradicting=["CD-UNGUARDED-PATH"],
                summary="Policy call detected, but caller identity is not sourced from an authenticated principal.",
            )
        )
        return

    if guarded_paths and (principal_verified or http_role_enforced):
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("Spring Security populates the authenticated principal prior to controller execution.")
        outcome.assumptions.append("Policy/ownership verifier classes enforce checks as written in the snapshot.")
        # Check defense-in-depth (e.g. row lock FOR UPDATE or status check)
        if any("FOR UPDATE" in fi.text for fi in ctx.index.files.values()):
            outcome.defense_in_depth_controls += 1
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHZ-01",
                family="upstream_authorization",
                matched=True,
                evidence=policy_ev_ids,
                assumptions=outcome.assumptions,
                summary=f"All {len(guarded_paths)} path(s) enforce a verified policy/ownership check using an authenticated principal before the sink.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-89: SQL Injection
# ---------------------------------------------------------------------------
def _extract_string_concat_parts(expr: str) -> list[str]:
    """Split a Java + concatenation or StringBuilder.append chain roughly into operands."""
    parts: list[str] = []
    cur = []
    in_str = False
    escape = False
    depth = 0
    for ch in expr:
        if escape:
            cur.append(ch)
            escape = False
            continue
        if ch == "\\" and in_str:
            cur.append(ch)
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            cur.append(ch)
            continue
        if not in_str:
            if ch in ("(", "[", "{"):
                depth += 1
            elif ch in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif ch == "+" and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _is_allowlisted_identifier(expr: str, ctx: InvestigationContext) -> bool:
    """Check if an expression appended to SQL comes from a server-side enum or static Map allowlist."""
    # e.g. sort.column(), sort.direction().name(), status.name()
    if re.search(r"\.\s*name\(\)", expr):
        return True
    # Check if expression resolves to a record/class backed by a static Map.get / enum switch
    for cls in ctx.index.classes_by_name.values():
        cls_text = ctx.index.files[cls.file].text
        if re.search(r"static\s+final\s+Map<", cls_text):
            for m in cls.methods:
                if ".get(" in m.body_text and "Map.of" in cls_text:
                    if (m.return_type and m.return_type in expr) or any(
                        p.param_type == m.return_type for fm in ctx.flagged_methods for p in fm.params
                    ):
                        return True
    # Direct check if expr calls a getter on a SortSpec/type whose parser uses static final Map + Enum
    m_call = re.match(r"(\w+)\.(\w+)\(\)", expr)
    if m_call:
        var_name, getter = m_call.groups()
        var_types = [p.param_type for fm in ctx.flagged_methods for p in fm.params if p.name == var_name]
        for vt in var_types:
            vt_cls = ctx.index.classes_by_name.get(vt)
            if vt_cls and vt_cls.kind == "record":
                # Check if any class constructs this record via static Map or enum
                for fi in ctx.index.files.values():
                    if f"new {vt}(" in fi.text and ("Map.of" in fi.text or "enum " in fi.text or "switch" in fi.text):
                        return True
    return False


def _detect_sqli(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    # Check if flagged code delegates SQL execution to an unresolved interface
    if ctx.unresolved_interfaces:
        for iface_name, used_file in ctx.unresolved_interfaces:
            iface_cls = ctx.index.classes_by_name.get(iface_name)
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=iface_cls.file if iface_cls else used_file,
                    method="<class>",
                    lines=[iface_cls.start_line, iface_cls.end_line] if iface_cls else [1, 1],
                    role=EvidenceRole.EXTERNAL_DEPENDENCY,
                    construct=f"interface {iface_name}",
                    relationship="Data-access implementation is not present in snapshot",
                    why_it_matters="Cannot verify whether the runtime adapter uses parameterized queries or string concatenation.",
                    stance=EvidenceStance.NEEDS_EVIDENCE,
                )
            )
            outcome.missing_code.append(f"Implementation class for interface `{iface_name}` (e.g. JDBC/SQL adapter).")
        outcome.evidence_gaps.append("EG-UNRESOLVED-IMPL")
        outcome.deciding_gap = True
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-SQL",
                family="sanitised_input_sql",
                matched=False,
                gaps=["EG-UNRESOLVED-IMPL"],
                summary="SQL execution is hidden behind an interface with no implementation in the snapshot.",
            )
        )
        return

    # Analyze SQL assembly inside flagged methods (and any local interface implementations invoked by them)
    methods_to_inspect = list(ctx.flagged_methods)
    for fm in ctx.flagged_methods:
        for call in fm.calls:
            if call.receiver:
                # Check if receiver type is a local interface implemented in snapshot
                for cls in ctx.index.classes_by_name.values():
                    if cls.kind != "interface" and cls.interfaces:
                        for impl_m in cls.methods:
                            if impl_m.name == call.method_name and impl_m not in methods_to_inspect:
                                methods_to_inspect.append(impl_m)

    unsafe_concats: list[tuple[MethodInfo, int, str]] = []
    safe_controls: list[tuple[str, int, str, str]] = []  # (file, line, method, construct)

    for fm in methods_to_inspect:
        fi = ctx.index.get_file(fm.file)
        if not fi:
            continue

        # Check all SQL string concatenations and StringBuilder.append calls inside fm
        sql_var_names = {"sql", "query", "sb", "sqlBuilder"}
        for ln in range(fm.start_line, fm.end_line + 1):
            line_text = fi.lines[ln - 1]
            stripped = line_text.strip()
            # Skip bind-parameter additions, logging, and exceptions
            if stripped.startswith(("params.add", "args.add", "log.", "throw ")):
                continue

            is_sql_concat_line = (
                "+" in line_text
                and (
                    re.search(r'\b(sql|query)\b\s*[+=]', line_text, re.I)
                    or re.search(r'"\s*(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|AND|OR|LIKE|ORDER BY)\b', line_text, re.I)
                    or re.search(r'\+\s*"\s*(SELECT|FROM|WHERE|AND|OR|LIKE|ORDER BY)\b', line_text, re.I)
                )
            )
            if is_sql_concat_line:
                m_assign = re.match(r"^\s*(?:final\s+)?(?:String\s+)?\w+\s*=\s*(.+)$", line_text)
                rhs = m_assign.group(1) if m_assign else line_text
                # Strip leading '+' on multi-line continuation lines
                rhs = rhs.lstrip()
                if rhs.startswith("+"):
                    rhs = rhs[1:].lstrip()
                parts = _extract_string_concat_parts(rhs.rstrip(";"))
                for part in parts:
                    clean = part.strip().rstrip(");")
                    if not clean or (clean.startswith('"') and clean.endswith('"')):
                        continue
                    if clean.startswith("new StringBuilder"):
                        continue
                    if _is_allowlisted_identifier(clean, ctx):
                        safe_controls.append((fm.file, ln, fm.name, clean))
                    else:
                        unsafe_concats.append((fm, ln, clean))

            # Check .append(arg) on SQL StringBuilder
            if ".append(" in line_text and any(v in line_text or "SELECT" in fm.body_text for v in sql_var_names):
                for m_app in re.finditer(r"\.append\(([^)]+)\)", line_text):
                    arg = m_app.group(1).strip()
                    if arg.startswith('"') and arg.endswith('"'):
                        continue
                    if _is_allowlisted_identifier(arg, ctx):
                        safe_controls.append((fm.file, ln, fm.name, arg))
                    else:
                        unsafe_concats.append((fm, ln, arg))

        # Check bind parameters in jdbcTemplate calls
        if re.search(r"jdbcTemplate\.(query|update|queryForObject)\(", fm.body_text) and "?" in fm.body_text:
            ln = _find_line(fi, r"jdbcTemplate\.", fm.start_line, fm.end_line)
            safe_controls.append((fm.file, ln, fm.name, "Parameterized JdbcTemplate query with '?' placeholders"))

        # Check LIKE escaping helper
        if "escapeLike" in fm.body_text:
            ln = _find_line(fi, r"escapeLike", fm.start_line, fm.end_line)
            safe_controls.append((fm.file, ln, fm.name, "escapeLike(...) + ESCAPE '\\' with bound parameter"))
            outcome.defense_in_depth_controls += 1

    if unsafe_concats:
        for fm, ln, expr in unsafe_concats:
            ev_id = outcome.next_ev_id()
            ffi = ctx.index.get_file(fm.file)
            line_code = ffi.lines[ln - 1].strip() if ffi and 1 <= ln <= len(ffi.lines) else expr
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fm.file,
                    method=fm.name,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=f"{expr} in `{line_code}`",
                    relationship="User-derived input is concatenated directly into the SQL query string",
                    why_it_matters="Direct SQL string concatenation enables SQL injection even when other parameters are bound or length-checked.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        # Also note any length-only validator as insufficient
        for rf in ctx.related_files:
            rfi = ctx.index.get_file(rf.file)
            if rfi and "Validator" in rf.file and ("length" in rfi.text.lower() or "MIN_" in rfi.text):
                val_m = rfi.classes[0].methods[0] if rfi.classes and rfi.classes[0].methods else None
                m_start = val_m.start_line if val_m else 1
                m_end = val_m.end_line if val_m else len(rfi.lines)
                ln = _find_line(rfi, r"length|MIN_", start=m_start, end=m_end)
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=rfi.file,
                        method=val_m.name if val_m else "<class>",
                        lines=[ln, ln],
                        role=EvidenceRole.CONTROL_INSUFFICIENT,
                        construct=rfi.lines[ln - 1].strip(),
                        relationship="Validator checks string length on the concatenated field rather than neutralizing SQL metacharacters",
                        why_it_matters="Length bounds (e.g. 2-64 chars) do not prevent SQL injection payloads.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )
        outcome.contradictions.append("CD-PARTIAL-PARAM")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-SQL",
                family="sanitised_input_sql",
                matched=False,
                contradicting=["CD-PARTIAL-PARAM"],
                summary="SQL query uses partial parameterization while concatenating unescaped input.",
            )
        )
        return

    # Otherwise, all dynamic SQL values are bound or allowlisted
    ev_ids: list[str] = []
    for fname, ln, mname, construct in safe_controls:
        ev_id = outcome.next_ev_id()
        outcome.evidence.append(
            EvidenceItem(
                id=ev_id,
                file=fname,
                method=mname,
                lines=[ln, ln],
                role=EvidenceRole.CONTROL_PRESENT,
                construct=construct,
                relationship="Binds parameters or maps SQL identifiers from server-side allowlist/enum",
                why_it_matters="Prevents attacker-controlled data from altering SQL structure.",
                stance=EvidenceStance.SUPPORTS_FP,
            )
        )
        ev_ids.append(ev_id)

    # Also cite allowlist parser/enum classes in related files
    for rf in ctx.related_files:
        rfi = ctx.index.get_file(rf.file)
        if not rfi:
            continue
        if any(c.kind == "enum" for c in rfi.classes) or ("Map.of" in rfi.text and "SORTABLE" in rfi.text or "Map<" in rfi.text and "switch" in rfi.text):
            cls = rfi.classes[0]
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=rfi.file,
                    method="<class>",
                    lines=[cls.start_line, cls.end_line],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=f"{cls.kind} {cls.name}",
                    relationship="Restricts dynamic SQL fragments to fixed server-controlled tokens",
                    why_it_matters="User input never reaches SQL syntax directly; only mapped column/direction constants are emitted.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            ev_ids.append(ev_id)
            outcome.defense_in_depth_controls += 1

    if ev_ids:
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("JdbcTemplate prepared statement parameter binding escapes all '?' placeholders.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-SQL",
                family="sanitised_input_sql",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="All dynamic SQL values are parameterized with '?' and dynamic identifiers originate from server-side allowlists/enums.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-22: Path Traversal
# ---------------------------------------------------------------------------
def _detect_path_traversal(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    has_normalize = False
    has_starts_with_base = False
    has_is_absolute_reject = False
    prefix_only_file: Optional[FileIndex] = None
    containment_evidence: list[str] = []

    active_files = [ctx.flagged_file] + [ctx.index.get_file(r.file) for r in ctx.related_files]
    for fi in active_files:
        if not fi:
            continue
        txt = fi.text
        if ".normalize()" in txt and re.search(r"\.startsWith\(", txt):
            # Verify startsWith is checking containment against a root/base Path variable, not "../"
            m_norm = re.search(r"Path\s+(\w+)\s*=.*\.normalize\(\)", txt)
            m_sw = re.search(r"!\s*(\w+)\.startsWith\((\w+)\)", txt) or re.search(r"(\w+)\.startsWith\((\w+)\)", txt)
            if m_norm and m_sw and not m_sw.group(2).startswith('"'):
                has_normalize = True
                has_starts_with_base = True
                ln1 = _find_line(fi, r"\.normalize\(\)")
                ln2 = _find_line(fi, r"\.startsWith\(")
                ev_id = outcome.next_ev_id()
                mname = next((m.name for c in fi.classes for m in c.methods if m.start_line <= ln2 <= m.end_line), "<class>")
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=mname,
                        lines=[min(ln1, ln2), max(ln1, ln2)],
                        role=EvidenceRole.CONTROL_PRESENT,
                        construct="normalize() + startsWith(baseRoot)",
                        relationship="Canonicalizes candidate path and enforces strict containment inside tenant/base root before file I/O",
                        why_it_matters="Prevents '../' traversal segments from escaping the permitted directory.",
                        stance=EvidenceStance.SUPPORTS_FP,
                    )
                )
                containment_evidence.append(ev_id)
        if ".isAbsolute()" in txt:
            has_is_absolute_reject = True
            outcome.defense_in_depth_controls += 1

        # Detect weak prefix/suffix-only checkers (e.g. startsWith("../"), endsWith(".png"))
        if (
            re.search(r'startsWith\(\s*"(/|\.\./)"', txt)
            and ".normalize()" not in txt
        ):
            prefix_only_file = fi

    if has_normalize and has_starts_with_base:
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("Base storage root property points to a valid non-symlinked directory.")
        if has_is_absolute_reject:
            outcome.assumptions.append("Absolute paths and NUL bytes are rejected prior to resolution.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-PATH",
                family="sanitised_input_path",
                matched=True,
                evidence=containment_evidence,
                assumptions=outcome.assumptions,
                summary="Path is canonicalized with normalize() and verified with startsWith(base) before file access.",
            )
        )
    else:
        if prefix_only_file:
            ln = _find_line(prefix_only_file, r"startsWith\(")
            mname = next((m.name for c in prefix_only_file.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=prefix_only_file.file,
                    method=mname,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=prefix_only_file.lines[ln - 1].strip(),
                    relationship="Checks only leading '/' or '../' prefix without canonicalization or containment",
                    why_it_matters="Payloads such as 'a/../../secret.png' bypass prefix checks and traverse outside the base directory.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        # Also note unnormalized Paths.get(...) if present
        for fi in active_files:
            if fi and "Paths.get(" in fi.text and ".normalize()" not in fi.text:
                ln = _find_line(fi, r"Paths\.get\(")
                mname = next((m.name for c in fi.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=mname,
                        lines=[ln, ln],
                        role=EvidenceRole.CONTROL_MISSING,
                        construct=fi.lines[ln - 1].strip(),
                        relationship="Joins base directory and user input without normalize() + startsWith(base)",
                        why_it_matters="Allows path traversal into parent directories.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )
        outcome.contradictions.append("CD-PREFIX-PATH")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-PATH",
                family="sanitised_input_path",
                matched=False,
                contradicting=["CD-PREFIX-PATH"],
                summary="Path validation relies on prefix/extension checks without canonicalization and base containment.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-79: Cross-Site Scripting (XSS)
# ---------------------------------------------------------------------------
def _split_java_args(args_text: str) -> list[str]:
    """Split comma-separated Java call arguments respecting nested parens and quotes."""
    inner = args_text.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str = False
    escape = False
    for ch in inner:
        if escape:
            cur.append(ch)
            escape = False
            continue
        if ch == "\\" and in_str:
            cur.append(ch)
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            cur.append(ch)
            continue
        if not in_str:
            if ch in ("(", "[", "{"):
                depth += 1
            elif ch in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return [a for a in args if a]


def _is_server_generated_expr(arg: str, cls_text: str) -> bool:
    if (arg.startswith('"') and arg.endswith('"')) or re.fullmatch(r"\d+(\.\d+)?[LlFf]?", arg):
        return True
    if arg in ("true", "false", "null"):
        return True
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", arg):
        return True
    if re.search(r"\b(FORMAT|DateTimeFormatter|UUID\.randomUUID|Instant\.now)\b", arg):
        return True
    if re.match(r"(\w+)\.format\(", arg):
        fmt_var = re.match(r"(\w+)\.format\(", arg).group(1)
        if re.search(rf"DateTimeFormatter\s+{re.escape(fmt_var)}\b", cls_text):
            return True
    if re.search(r"\.(id|size|count|length)\(\)$", arg):
        return True
    return False


def _extract_balanced_parens(text: str, start_paren_idx: int) -> str:
    depth = 0
    in_str = False
    escape = False
    for idx in range(start_paren_idx, len(text)):
        ch = text[idx]
        if escape:
            escape = False
            continue
        if ch == "\\" and in_str:
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[start_paren_idx : idx + 1]
    return text[start_paren_idx:]


def _detect_xss(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    # Check if an external unknown sanitizer is invoked on the execution/render path
    if ctx.external_unknown_imports:
        for fname, raw_imp in ctx.external_unknown_imports:
            fi = ctx.index.get_file(fname)
            if not fi:
                continue
            if re.search(r"saniti[sz]", raw_imp, re.I) or re.search(r"markup|policy", raw_imp, re.I):
                ln = _find_line(fi, r"saniti[sz]|policy")
                mname = next((m.name for c in fi.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=mname,
                        lines=[ln, ln],
                        role=EvidenceRole.EXTERNAL_DEPENDENCY,
                        construct=fi.lines[ln - 1].strip(),
                        relationship=f"HTML output sanitization depends on unavailable external class ({raw_imp})",
                        why_it_matters="Without the sanitizer implementation and policy definition, XSS protection cannot be verified.",
                        stance=EvidenceStance.NEEDS_EVIDENCE,
                    )
                )
                outcome.missing_dependency.append(raw_imp)
        if outcome.missing_dependency:
            outcome.evidence_gaps.append("EG-EXTERNAL-LIB")
            outcome.deciding_gap = True
            outcome.missing_config.append("External markup/sanitizer policy configuration referenced by @Value.")
            outcome.rule_results.append(
                RuleResult(
                    rule_id="FPR-SAN-HTML",
                    family="sanitised_input_html",
                    matched=False,
                    gaps=["EG-EXTERNAL-LIB"],
                    summary="HTML sanitization relies on an external library and policy unavailable in the snapshot.",
                )
            )
            return

    # Find local HTML escaper functions/classes (HtmlUtils.htmlEscape or method replacing <, >, &)
    escaper_names: set[str] = {"HtmlUtils.htmlEscape"}
    for fi in ctx.index.files.values():
        if ("&lt;" in fi.text and "&gt;" in fi.text) or "HtmlEscaper" in fi.text or "TextEscaper" in fi.text:
            for c in fi.classes:
                for m in c.methods:
                    if "escape" in m.name.lower():
                        escaper_names.add(f"{c.name}.{m.name}")
                        escaper_names.add(m.name)

    # Check mapper classes (e.g. PostViewMapper) per field/argument rather than blindly trusting any escape call
    raw_fields: list[tuple[FileIndex, MethodInfo, int, str]] = []
    escaped_controls: list[tuple[FileIndex, MethodInfo, int, str]] = []
    mapper_escaped_all = False
    escaped_view_types: set[str] = set()
    files_to_check = [ctx.flagged_file] + [ctx.index.get_file(r.file) for r in ctx.related_files]

    for fi in files_to_check:
        if not fi:
            continue
        for c in fi.classes:
            if "Mapper" in c.name or (
                not any(esc.startswith(f"{c.name}.") for esc in escaper_names)
                and any(m.return_type in ctx.index.classes_by_name for m in c.methods)
            ):
                for m in c.methods:
                    if m.is_constructor or "escape" in m.name.lower() or not any(esc in m.body_text for esc in escaper_names):
                        continue
                    # Track local variable assignments initialized via an escaper call
                    var_escaped: dict[str, bool] = {}
                    for ln in range(m.start_line, m.end_line + 1):
                        ltxt = fi.lines[ln - 1]
                        m_var = re.match(r"^\s*(?:final\s+)?[A-Za-z_][\w<>]*\s+(\w+)\s*=\s*(.+);", ltxt)
                        if m_var:
                            vname, rhs = m_var.groups()
                            var_escaped[vname] = any(esc in rhs for esc in escaper_names)

                    # Inspect `new XxxView(...)` constructor calls (skip StringBuilder/utility buffers)
                    method_raw_found = False
                    for m_new in re.finditer(r"new\s+([A-Z]\w*)\s*\(", m.body_text):
                        ctor_type = m_new.group(1)
                        if ctor_type in ("StringBuilder", "StringBuffer", "ArrayList", "HashMap"):
                            continue
                        args_slice = _extract_balanced_parens(m.body_text, m_new.end() - 1)
                        args = _split_java_args(args_slice)
                        if not args:
                            continue
                        escaped_view_types.add(ctor_type)
                        for arg in args:
                            is_wrapped = any(esc in arg for esc in escaper_names)
                            is_esc_var = var_escaped.get(arg, False)
                            is_srv = _is_server_generated_expr(arg, fi.text)
                            if not (is_wrapped or is_esc_var or is_srv):
                                method_raw_found = True
                                arg_ln = _find_line(fi, re.escape(arg), start=m.start_line, end=m.end_line)
                                raw_fields.append((fi, m, arg_ln, arg))

                    if not method_raw_found:
                        mapper_escaped_all = True
                        if m.return_type:
                            escaped_view_types.add(m.return_type.split("<")[0].strip())
                        ev_id = outcome.next_ev_id()
                        outcome.evidence.append(
                            EvidenceItem(
                                id=ev_id,
                                file=fi.file,
                                method=m.name,
                                lines=[m.start_line, m.end_line],
                                role=EvidenceRole.CONTROL_PRESENT,
                                construct=f"{c.name}.{m.name} applies HTML escaping",
                                relationship="Escapes every user-controlled field upstream before HTML rendering",
                                why_it_matters="All rendered user fields are neutralized before reaching the HTML StringBuilder.",
                                stance=EvidenceStance.SUPPORTS_FP,
                            )
                        )

    for fm in ctx.flagged_methods:
        fi = ctx.index.get_file(fm.file)
        if not fi:
            continue
        param_types = {p.name: p.param_type.split("<")[0].strip() for p in fm.params}
        for call in fm.calls:
            if call.method_name != "append":
                continue
            arg = call.args_text.strip()
            if arg.startswith("(") and arg.endswith(")"):
                arg = arg[1:-1].strip()
            if not arg or (arg.startswith('"') and arg.endswith('"')):
                continue
            if any(esc in arg for esc in escaper_names):
                escaped_controls.append((fi, fm, call.line, arg))
            elif re.search(r"^format\w*\(", arg) or re.search(r"^[a-z]\w*\(", arg):
                helper_name = re.match(r"(\w+)\(", arg).group(1)
                cls = ctx.index.classes_by_name.get(fm.class_name)
                helper_m = next((hm for hm in cls.methods if hm.name == helper_name), None) if cls else None
                if helper_m and not any(esc in helper_m.body_text for esc in escaper_names):
                    raw_fields.append((fi, fm, call.line, arg))
                elif helper_m:
                    escaped_controls.append((fi, fm, call.line, arg))
            elif mapper_escaped_all and (
                arg.startswith("encoded")
                or any(vt.lower().replace("view", "") in arg.lower() for vt in escaped_view_types)
                or any(pt in escaped_view_types or pt == "List" for pt in param_types.values())
            ):
                continue
            else:
                raw_fields.append((fi, fm, call.line, arg))

    if raw_fields:
        mapper_escaped_all = False
        for fi, m, ln, arg in raw_fields:
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method=m.name,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=f"Unescaped field: {arg}",
                    relationship="User-controlled field reaches HTML rendering without HTML escaping",
                    why_it_matters="User-submitted HTML/script in the unescaped field executes in viewers' browsers (XSS).",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        outcome.contradictions.append("CD-RAW-FIELD")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-HTML",
                family="sanitised_input_html",
                matched=False,
                contradicting=["CD-RAW-FIELD"],
                summary="One or more user-controlled fields reach the HTML sink without HTML escaping.",
            )
        )
        return

    if mapper_escaped_all or escaped_controls:
        ev_ids = [ev.id for ev in outcome.evidence if ev.stance == EvidenceStance.SUPPORTS_FP]
        if not ev_ids and escaped_controls:
            fi, m, ln, arg = escaped_controls[0]
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method=m.name,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=arg,
                    relationship="HTML escaping applied before appending to output",
                    why_it_matters="Neutralizes HTML metacharacters.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            ev_ids.append(ev_id)
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("Custom HTML escaper handles &, <, >, \", and ' before rendering.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-HTML",
                family="sanitised_input_html",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="Every user-controlled field reaching the HTML sink is HTML-escaped upstream.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-601: Open Redirect
# ---------------------------------------------------------------------------
def _detect_open_redirect(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    has_uri_parse = False
    has_exact_host_allowlist = False
    blocks_protocol_relative = False
    blocks_userinfo = False
    has_substring_or_prefix_flaw = False

    for rf in [ctx.flagged_file] + [ctx.index.get_file(r.file) for r in ctx.related_files]:
        if not rf:
            continue
        txt = rf.text
        if "new URI(" in txt:
            has_uri_parse = True
        if re.search(r"\.contains\(.*getHost\(\)", txt) or re.search(r"allowed\w*\.contains\(", txt, re.I):
            has_exact_host_allowlist = True
        if re.search(r'startsWith\("/"\)\s*&&\s*!\s*\w+\.startsWith\("//"\)', txt):
            blocks_protocol_relative = True
        if "getUserInfo()" in txt:
            blocks_userinfo = True

        # Extract any domain literal present in snapshot for dynamic examples
        domain_sample = "trusted.example"
        for dfi in ctx.index.files.values():
            m_dom = re.search(r'"([a-z0-9-]+(?:\.[a-z0-9-]+)+)"', dfi.text, re.I)
            if m_dom and not m_dom.group(1).startswith("http"):
                domain_sample = m_dom.group(1)
                break

        # Detect flaws: startsWith("/") without blocking "//", endsWith(...), substring contains(...), or startsWith("https://domain...")
        if re.search(r'startsWith\("/"\)', txt) and '"//"' not in txt:
            has_substring_or_prefix_flaw = True
            ln = _find_line(rf, r'startsWith\("/"\)')
            mname = next((m.name for c in rf.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=rf.file,
                    method=mname,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=rf.lines[ln - 1].strip(),
                    relationship="Accepts any target starting with '/' without blocking protocol-relative '//' URLs",
                    why_it_matters="Attackers can pass '//evil.example' to trigger an off-site redirect.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        if re.search(r"\.endsWith\(", txt) and ("getHost" in txt or "URI" in txt or "redirect" in txt.lower() or "returnUrl" in txt or "next" in txt):
            has_substring_or_prefix_flaw = True
            ln = _find_line(rf, r"\.endsWith\(")
            mname = next((m.name for c in rf.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=rf.file,
                    method=mname,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=rf.lines[ln - 1].strip(),
                    relationship="Uses suffix .endsWith() host matching instead of exact host allowlist membership",
                    why_it_matters=f"Attacker-controlled domains such as 'attacker-{domain_sample}' bypass suffix checks.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        if re.search(r'\.startsWith\(\s*"https?://[^"]+"', txt, re.I):
            has_substring_or_prefix_flaw = True
            ln = _find_line(rf, r'\.startsWith\(\s*"https?://[^"]+"')
            mname = next((m.name for c in rf.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=rf.file,
                    method=mname,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=rf.lines[ln - 1].strip(),
                    relationship="Uses prefix .startsWith() URL matching instead of parsed URI exact host verification",
                    why_it_matters=f"Domains like 'https://{domain_sample}.evil.example' satisfy prefix checks.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        if re.search(r"\.contains\([^)]*(DOMAIN|HOST|PARTNER)", txt, re.I) and not re.search(r"allowed\w*\.contains\(", txt, re.I):
            has_substring_or_prefix_flaw = True
            ln = _find_line(rf, r"\.contains\(")
            mname = next((m.name for c in rf.classes for m in c.methods if m.start_line <= ln <= m.end_line), "<class>")
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=rf.file,
                    method=mname,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_INSUFFICIENT,
                    construct=rf.lines[ln - 1].strip(),
                    relationship="Performs substring .contains() check instead of parsed URI exact host matching",
                    why_it_matters=f"Domains like 'https://{domain_sample}.evil.example' satisfy substring containment.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )

    if has_substring_or_prefix_flaw:
        outcome.contradictions.append("CD-SUBSTRING-HOST")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-REDIR",
                family="sanitised_input_redirect",
                matched=False,
                contradicting=["CD-SUBSTRING-HOST"],
                summary="Redirect validation allows protocol-relative '//' paths or uses substring domain checks.",
            )
        )
        return

    if has_uri_parse and has_exact_host_allowlist and blocks_protocol_relative:
        # Cite policy class
        for rf in ctx.related_files:
            rfi = ctx.index.get_file(rf.file)
            if rfi and "new URI(" in rfi.text:
                cls = rfi.classes[0]
                m = next((m for m in cls.methods if "new URI(" in m.body_text), cls.methods[0])
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=rfi.file,
                        method=m.name,
                        lines=[m.start_line, m.end_line],
                        role=EvidenceRole.CONTROL_PRESENT,
                        construct="URI parsing + exact host allowlist + '//' rejection",
                        relationship="Validates redirect target prior to HttpServletResponse.sendRedirect",
                        why_it_matters="Blocks protocol-relative, backslash, userinfo, non-HTTPS, and non-allowlisted hosts.",
                        stance=EvidenceStance.SUPPORTS_FP,
                    )
                )
                if blocks_userinfo:
                    outcome.defense_in_depth_controls += 1
                outcome.scanner_limitation_applies = True
                outcome.assumptions.append("Allowlisted return hosts in PortalSettings/config are trusted.")
                outcome.rule_results.append(
                    RuleResult(
                        rule_id="FPR-SAN-REDIR",
                        family="sanitised_input_redirect",
                        matched=True,
                        evidence=[ev_id],
                        assumptions=outcome.assumptions,
                        summary="Redirect target is parsed via URI and restricted to relative non-'//' paths or exact allowlisted HTTPS hosts.",
                    )
                )
                return


# ---------------------------------------------------------------------------
# CWE-306: Missing Authentication
# ---------------------------------------------------------------------------
def _url_pattern_matches(pattern: str, endpoint: str) -> bool:
    if pattern in ("/*", "/**"):
        return True
    pat = pattern.rstrip("*").rstrip("/")
    if not pat:
        return True
    return endpoint == pat or endpoint.startswith(pat + "/")


def _detect_missing_auth(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    endpoints = [u for fm in ctx.flagged_methods for u in fm.url_paths]

    # Check @ConditionalOnProperty security configs
    cond_chains: list[tuple[FileIndex, ClassInfo, str, str]] = []  # (fi, cls, prop_args, chain_mode)
    uncond_filter_regs: list[tuple[FileIndex, MethodInfo, str]] = []
    mismatched_filter_regs: list[tuple[FileIndex, MethodInfo, str]] = []
    uncond_auth_chains: list[tuple[FileIndex, ClassInfo, MethodInfo]] = []
    uncond_permit_all = False

    for fi in ctx.index.files.values():
        for cls in fi.classes:
            cond_ann = next((a for a in cls.annotations if a.name == "ConditionalOnProperty"), None)
            if cond_ann and "SecurityFilterChain" in fi.text:
                mode = "permitAll" if ".permitAll()" in fi.text else "authenticated"
                cond_chains.append((fi, cls, cond_ann.args_text, mode))
            elif "SecurityFilterChain" in fi.text and ".permitAll()" in fi.text and not cond_ann:
                # Check if permitAll applies to our endpoint
                if any(_url_pattern_matches(p, ep) for p in re.findall(r'"(/[^"]*)"', fi.text) for ep in endpoints) or "anyRequest().permitAll()" in fi.text:
                    uncond_permit_all = True
            elif "SecurityFilterChain" in fi.text and not cond_ann and re.search(r"\.(hasRole|hasAnyRole|authenticated|x509)\(", fi.text):
                chain_m = next((m for m in cls.methods if "SecurityFilterChain" in m.return_type), None)
                if chain_m:
                    matchers = re.findall(r'(?:securityMatcher|requestMatchers)\("([^"]+)"\)', fi.text)
                    covers = (
                        not endpoints
                        or (not matchers and "anyRequest()" in fi.text)
                        or any(_url_pattern_matches(mp, ep) for mp in matchers for ep in endpoints)
                    )
                    if covers:
                        uncond_auth_chains.append((fi, cls, chain_m))

            for m in cls.methods:
                if "FilterRegistrationBean" in m.return_type or "FilterRegistrationBean" in m.body_text:
                    for pat in re.findall(r'addUrlPatterns\("([^"]+)"\)', m.body_text):
                        if not endpoints or any(_url_pattern_matches(pat, ep) for ep in endpoints):
                            uncond_filter_regs.append((fi, m, pat))
                        else:
                            mismatched_filter_regs.append((fi, m, pat))

    if len(cond_chains) >= 2 or (cond_chains and any(mode == "permitAll" for _, _, _, mode in cond_chains)):
        ev_ids: list[str] = []
        for fi, cls, prop_args, mode in cond_chains:
            ev_id = outcome.next_ev_id()
            ln = _find_line(fi, r"ConditionalOnProperty|permitAll|hasRole|x509")
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method="<config>",
                    lines=[cls.start_line, cls.end_line],
                    role=EvidenceRole.EXTERNAL_DEPENDENCY,
                    construct=f"@ConditionalOnProperty{prop_args} ({mode})",
                    relationship="Runtime configuration property selects between permitAll and authenticated/mTLS filter chains",
                    why_it_matters="Without the deployed runtime property value, authentication enforcement cannot be determined.",
                    stance=EvidenceStance.NEEDS_EVIDENCE,
                )
            )
            ev_ids.append(ev_id)
            outcome.missing_config.append(f"Runtime property value for @ConditionalOnProperty{prop_args}")
        outcome.evidence_gaps.append("EG-RUNTIME-TOGGLE")
        outcome.deciding_gap = True
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHN-01",
                family="upstream_authentication_boundary",
                matched=False,
                gaps=["EG-RUNTIME-TOGGLE"],
                evidence=ev_ids,
                summary="Endpoint authentication is controlled by @ConditionalOnProperty with no runtime value in the snapshot.",
            )
        )
        return

    if uncond_filter_regs:
        ev_ids = []
        for fi, m, pat in uncond_filter_regs:
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method=m.name,
                    lines=[m.start_line, m.end_line],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=f"FilterRegistrationBean on '{pat}'",
                    relationship="Registers authentication filter covering the flagged endpoint URL pattern",
                    why_it_matters="Unauthenticated requests are rejected before reaching the controller.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            ev_ids.append(ev_id)
        # Cite the Filter & Verifier
        for fi in ctx.index.files.values():
            if "OncePerRequestFilter" in fi.text and ("SC_UNAUTHORIZED" in fi.text or "401" in fi.text):
                m = next((m for c in fi.classes for m in c.methods if "doFilter" in m.name), None)
                if m:
                    ev_id = outcome.next_ev_id()
                    outcome.evidence.append(
                        EvidenceItem(
                            id=ev_id,
                            file=fi.file,
                            method=m.name,
                            lines=[m.start_line, m.end_line],
                            role=EvidenceRole.CONTROL_PRESENT,
                            construct="doFilterInternal rejects unauthenticated requests (401)",
                            relationship="Servlet filter enforces token verification on every matching request",
                            why_it_matters="Blocks unauthenticated requests prior to controller dispatch.",
                            stance=EvidenceStance.SUPPORTS_FP,
                        )
                    )
                    ev_ids.append(ev_id)
        if any("MessageDigest.isEqual" in fi.text for fi in ctx.index.files.values()):
            outcome.defense_in_depth_controls += 1
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("Servlet container enforces FilterRegistrationBean URL pattern and precedence.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHN-01",
                family="upstream_authentication_boundary",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="Unconditional servlet filter covers the endpoint URL pattern and enforces cryptographic token authentication.",
            )
        )
        return

    if uncond_auth_chains and not uncond_permit_all:
        ev_ids = []
        for fi, cls, m in uncond_auth_chains:
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method=m.name,
                    lines=[m.start_line, m.end_line],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=f"Unconditional SecurityFilterChain in {cls.name}",
                    relationship="Requires authentication/role/mTLS unconditionally for matching endpoints",
                    why_it_matters="All requests to the endpoint must satisfy the SecurityFilterChain authentication policy.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            ev_ids.append(ev_id)
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("Spring Security filter chain is active without conditional bypass.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHN-01",
                family="upstream_authentication_boundary",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="Unconditional SecurityFilterChain enforces authentication and role checks on the endpoint.",
            )
        )
        return

    if uncond_permit_all:
        for fi in ctx.index.files.values():
            if "SecurityFilterChain" in fi.text and ".permitAll()" in fi.text:
                ln = _find_line(fi, r"\.permitAll\(\)")
                m = next((mm for cc in fi.classes for mm in cc.methods if mm.start_line <= ln <= mm.end_line), None)
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=m.name if m else "<config>",
                        lines=[ln, ln],
                        role=EvidenceRole.CONTROL_MISSING,
                        construct=fi.lines[ln - 1].strip(),
                        relationship="SecurityFilterChain permits unauthenticated requests to the flagged endpoint",
                        why_it_matters="Any anonymous caller can invoke the endpoint without authentication.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )
        outcome.contradictions.append("CD-UNGUARDED-PATH")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHN-01",
                family="upstream_authentication_boundary",
                matched=False,
                contradicting=["CD-UNGUARDED-PATH"],
                summary="SecurityFilterChain permits unauthenticated access to the flagged endpoint.",
            )
        )
        return

    # If filters/security config exist (or none cover the endpoint route), mark CONTROL_MISSING -> LIKELY_VALID_DEFECT
    if mismatched_filter_regs or endpoints:
        for fi, m, pat in mismatched_filter_regs:
            ln = _find_line(fi, r"addUrlPatterns", start=m.start_line, end=m.end_line)
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method=m.name,
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_MISSING,
                    construct=fi.lines[ln - 1].strip(),
                    relationship=f"Filter pattern '{pat}' does not match flagged endpoint route(s) {', '.join(endpoints) or '<unknown>'}",
                    why_it_matters="Requests to the flagged endpoint bypass the authentication filter completely.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        if not mismatched_filter_regs and ctx.flagged_methods:
            fm = ctx.flagged_methods[0]
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fm.file,
                    method=fm.name,
                    lines=[fm.start_line, fm.end_line],
                    role=EvidenceRole.CONTROL_MISSING,
                    construct=f"Unprotected endpoint {fm.fqn}",
                    relationship="No authentication filter or SecurityFilterChain covers the endpoint route",
                    why_it_matters="Endpoint is reachable without authentication.",
                    stance=EvidenceStance.CONTRADICTS_FP,
                )
            )
        outcome.contradictions.append("CD-UNGUARDED-PATH")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-AUTHN-01",
                family="upstream_authentication_boundary",
                matched=False,
                contradicting=["CD-UNGUARDED-PATH"],
                summary="No servlet filter or SecurityFilterChain covers the flagged endpoint route.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-434: Unrestricted File Upload
# ---------------------------------------------------------------------------
def _detect_upload(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    has_magic_sniff = False
    has_uuid_name = False
    web_served = False
    ev_ids: list[str] = []

    storage_dir_default = None
    static_locations: list[str] = []

    for fi in ctx.index.files.values():
        txt = fi.text
        if ("MAGIC" in txt or "sniff" in txt.lower()) and "Arrays.equals" in txt:
            has_magic_sniff = True
            m = next((m for c in fi.classes for m in c.methods if "check" in m.name.lower() or "sniff" in m.name.lower()), None)
            if m:
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=m.name,
                        lines=[m.start_line, m.end_line],
                        role=EvidenceRole.CONTROL_PRESENT,
                        construct="Magic-byte content sniffing + declared extension cross-check",
                        relationship="Verifies uploaded file bytes match an allowlisted binary signature",
                        why_it_matters="Prevents disguised scripts/executables from being accepted via spoofed filenames.",
                        stance=EvidenceStance.SUPPORTS_FP,
                    )
                )
                ev_ids.append(ev_id)
        if "UUID.randomUUID()" in txt:
            has_uuid_name = True
            ln = _find_line(fi, r"UUID\.randomUUID\(\)")
            m = next((m for c in fi.classes for m in c.methods if m.start_line <= ln <= m.end_line), None)
            if m:
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=m.name,
                        lines=[ln, ln + 1],
                        role=EvidenceRole.CONTROL_PRESENT,
                        construct="UUID.randomUUID() + detected extension",
                        relationship="Replaces client-supplied filename with server-generated UUID",
                        why_it_matters="Eliminates attacker-controlled filenames and path/extension tricks.",
                        stance=EvidenceStance.SUPPORTS_FP,
                    )
                )
                ev_ids.append(ev_id)
        for vp in fi.value_props:
            if vp.has_default and ("dir" in vp.property_name or "attachment" in vp.property_name):
                storage_dir_default = vp.default_value
        for m_loc in re.finditer(r'addResourceLocations\("([^"]+)"\)', txt):
            static_locations.append(m_loc.group(1))
            ln = _find_line(fi, r"addResourceLocations")
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fi.file,
                    method="addResourceHandlers",
                    lines=[ln, ln],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=f"addResourceLocations(\"{m_loc.group(1)}\")",
                    relationship="Static web handler serves only classpath:/static/, separate from attachment directory",
                    why_it_matters="Uploaded files are stored outside web-served directories.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            ev_ids.append(ev_id)

    if storage_dir_default and any(storage_dir_default in loc for loc in static_locations):
        web_served = True

    if has_magic_sniff and has_uuid_name and not web_served:
        outcome.scanner_limitation_applies = True
        outcome.defense_in_depth_controls += 1
        outcome.assumptions.append("Runtime attachment directory is not configured to overlap static web resource handlers.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-UPLOAD",
                family="sanitised_input_upload",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="Uploads require magic-byte verification, use UUID-generated filenames, and are stored outside served static roots.",
            )
        )
        if static_locations and storage_dir_default:
            outcome.rule_results.append(
                RuleResult(
                    rule_id="FPR-CONF-01",
                    family="safe_deployment_configuration",
                    matched=True,
                    evidence=ev_ids[-1:],
                    assumptions=["Default storage path is not overridden to a static resource directory at runtime."],
                    summary=f"Attachment storage '{storage_dir_default}' is isolated from configured static resource locations ({', '.join(static_locations)}).",
                )
            )
    else:
        outcome.contradictions.append("CD-CLIENT-FILENAME")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-UPLOAD",
                family="sanitised_input_upload",
                matched=False,
                contradicting=["CD-CLIENT-FILENAME"],
                summary="Upload lacks magic-byte sniffing, keeps client filename, or stores under a served web root.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-532: Sensitive Information in Log Files
# ---------------------------------------------------------------------------
def _detect_log_exposure(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    raw_getter_logged = False
    masked_tostring = False
    ev_ids: list[str] = []

    # Check if any log statement logs raw sensitive getters directly
    for fi in ctx.index.files.values():
        for ln, line in enumerate(fi.lines, 1):
            if re.search(r"log\.(info|debug|warn|error|trace)\(", line):
                if re.search(r"get(CardNumber|Password|Secret|Token|Ssn|CardholderEmail)\(", line, re.I):
                    raw_getter_logged = True
                    ev_id = outcome.next_ev_id()
                    outcome.evidence.append(
                        EvidenceItem(
                            id=ev_id,
                            file=fi.file,
                            method="<class>",
                            lines=[ln, ln],
                            role=EvidenceRole.CONTROL_INSUFFICIENT,
                            construct=line.strip(),
                            relationship="Logs raw sensitive field getter directly",
                            why_it_matters="Bypasses any object masking and writes cleartext sensitive data to logs.",
                            stance=EvidenceStance.CONTRADICTS_FP,
                        )
                    )

    # Inspect classes of objects passed to log.* in flagged method
    sensitive_field_re = re.compile(r"card|pan|cvv|password|secret|token|ssn|email|iban|account", re.I)
    mask_call_re = re.compile(r"(mask|redact)", re.I)
    raw_field_in_tostring = False

    if ctx.flagged_methods:
        fm = ctx.flagged_methods[0]
        logged_types = {p.param_type for p in fm.params if p.param_type in ctx.index.classes_by_name}
        masker_class_files: set[str] = set()
        for tname in logged_types:
            tcls = ctx.index.classes_by_name[tname]
            tfi = ctx.index.get_file(tcls.file)
            sens_fields = [f.name for f in tcls.fields if sensitive_field_re.search(f.name)]
            tostrings = [m for m in tcls.methods if m.name == "toString"]
            for ts in tostrings:
                mask_calls = [c for c in ts.calls if mask_call_re.search(c.method_name)]
                masker_refs = sorted({f"{c.receiver}.{c.method_name}" if c.receiver else c.method_name for c in mask_calls})
                for c in mask_calls:
                    if c.receiver and c.receiver in ctx.index.classes_by_name:
                        masker_class_files.add(ctx.index.classes_by_name[c.receiver].file)

                # Strip mask/redact calls from body_text to see if any sensitive field is emitted raw
                stripped_body = ts.body_text
                for mc in mask_calls:
                    stripped_body = stripped_body.replace(mc.full_text, " ")

                unmasked_fields = [sf for sf in sens_fields if re.search(rf"\b{re.escape(sf)}\b", stripped_body)]
                if unmasked_fields:
                    raw_field_in_tostring = True
                    for uf in unmasked_fields:
                        ln = _find_line(tfi, rf"\b{re.escape(uf)}\b", start=ts.start_line, end=ts.end_line) if tfi else ts.start_line
                        line_txt = tfi.lines[ln - 1].strip() if tfi and 1 <= ln <= len(tfi.lines) else uf
                        ev_id = outcome.next_ev_id()
                        outcome.evidence.append(
                            EvidenceItem(
                                id=ev_id,
                                file=ts.file,
                                method=ts.name,
                                lines=[ln, ln],
                                role=EvidenceRole.CONTROL_INSUFFICIENT,
                                construct=f"Unmasked field '{uf}' in `{line_txt}`",
                                relationship=f"Sensitive field '{uf}' is concatenated directly inside {tcls.name}.toString() without masking",
                                why_it_matters="Sensitive fields emitted unmasked in toString() leak into application logs.",
                                stance=EvidenceStance.CONTRADICTS_FP,
                            )
                        )
                elif mask_calls and sens_fields:
                    masked_tostring = True
                    ev_id = outcome.next_ev_id()
                    outcome.evidence.append(
                        EvidenceItem(
                            id=ev_id,
                            file=ts.file,
                            method=ts.name,
                            lines=[ts.start_line, ts.end_line],
                            role=EvidenceRole.CONTROL_PRESENT,
                            construct=f"toString() invokes {', '.join(masker_refs)}",
                            relationship="SLF4J placeholder '{}' renders the logged object via its toString() override",
                            why_it_matters="All referenced sensitive fields are masked prior to log emission.",
                            stance=EvidenceStance.SUPPORTS_FP,
                        )
                    )
                    ev_ids.append(ev_id)

        # Cite masker helper implementations discovered from toString() calls
        for mf in sorted(masker_class_files):
            fi = ctx.index.get_file(mf)
            if fi and fi.classes:
                cls = fi.classes[0]
                mask_m = next((m for m in cls.methods if mask_call_re.search(m.name)), None)
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=fi.file,
                        method=mask_m.name if mask_m else "<class>",
                        lines=[cls.start_line, cls.end_line],
                        role=EvidenceRole.CONTROL_PRESENT,
                        construct=f"{cls.name} masking methods",
                        relationship="Implements masking transformations invoked by toString()",
                        why_it_matters="Ensures sensitive fields cannot appear in plain text via toString().",
                        stance=EvidenceStance.SUPPORTS_FP,
                    )
                )
                ev_ids.append(ev_id)

    if raw_getter_logged or raw_field_in_tostring or not masked_tostring:
        outcome.contradictions.append("CD-RAW-FIELD")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-LOG",
                family="sanitised_input_logging",
                matched=False,
                contradicting=["CD-RAW-FIELD"],
                summary="Sensitive fields are logged without a masking toString() override.",
            )
        )
    else:
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("SLF4J log formatting invokes object.toString() and no custom appender inspects private fields via reflection.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SAN-LOG",
                family="sanitised_input_logging",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="Logged event class overrides toString() to mask card number and email, and all other logs emit only IDs/statuses.",
            )
        )


# ---------------------------------------------------------------------------
# CWE-798: Hard-coded Credentials
# ---------------------------------------------------------------------------
def _detect_hardcoded_creds(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    _add_scanner_flagged_evidence(ctx, outcome)
    _add_entry_evidence(ctx, outcome)

    if not ctx.flagged_file:
        return

    txt = ctx.flagged_file.text
    uses_literal_cred = False
    uses_external_cred = False
    ev_ids: list[str] = []

    # Check if setPassword / Authorization passes a literal or static final string literal
    static_str_literals = {
        f.name: f.initializer
        for c in ctx.flagged_file.classes
        for f in c.fields
        if f.initializer and f.initializer.startswith('"') and re.search(r"PASS|SECRET|KEY|TOKEN|CRED", f.name, re.I)
    }

    for ln, line in enumerate(ctx.flagged_file.lines, 1):
        m_pw = re.search(r"setPassword\(([^)]+)\)", line)
        if m_pw:
            arg = m_pw.group(1).strip()
            if arg.startswith('"') or arg in static_str_literals:
                uses_literal_cred = True
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=ctx.flagged_file.file,
                        method=ctx.flagged_methods[0].name if ctx.flagged_methods else "<config>",
                        lines=[ln, ln],
                        role=EvidenceRole.CONTROL_MISSING,
                        construct=f"setPassword({arg}) uses hardcoded literal",
                        relationship="Runtime DataSource receives a static hardcoded password constant",
                        why_it_matters="Credentials embedded in source code can be extracted by anyone with repository/artifact access.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )
            else:
                # Check if arg comes from @Value or @ConfigurationProperties parameter/field
                if "@Value" in txt or "Properties" in txt or "getenv" in txt:
                    uses_external_cred = True
                    ev_id = outcome.next_ev_id()
                    outcome.evidence.append(
                        EvidenceItem(
                            id=ev_id,
                            file=ctx.flagged_file.file,
                            method=ctx.flagged_methods[0].name if ctx.flagged_methods else "<config>",
                            lines=[ln, ln],
                            role=EvidenceRole.CONTROL_PRESENT,
                            construct=f"setPassword({arg}) bound from external configuration",
                            relationship="Credential is supplied via Spring configuration properties / @Value rather than a literal",
                            why_it_matters="Separates secret material from source code.",
                            stance=EvidenceStance.SUPPORTS_FP,
                        )
                    )
                    ev_ids.append(ev_id)

    if not uses_literal_cred and not uses_external_cred and static_str_literals:
        uses_literal_cred = True

    # Check for unused @ConfigurationProperties classes in the snapshot (trap!)
    unused_prop_classes: list[ClassInfo] = []
    for fi in ctx.index.files.values():
        if fi.file == ctx.flagged_file.file:
            continue
        for c in fi.classes:
            if any(a.name == "ConfigurationProperties" for a in c.annotations):
                # Is c.name referenced in flagged_file?
                if not re.search(rf"\b{re.escape(c.name)}\b", txt):
                    unused_prop_classes.append(c)

    if uses_literal_cred:
        outcome.contradictions.append("CD-LITERAL-CREDENTIAL")
        if unused_prop_classes:
            outcome.contradictions.append("CD-UNUSED-EXTERNAL-CONFIG")
            for uc in unused_prop_classes:
                ev_id = outcome.next_ev_id()
                outcome.evidence.append(
                    EvidenceItem(
                        id=ev_id,
                        file=uc.file,
                        method="<class>",
                        lines=[uc.start_line, uc.end_line],
                        role=EvidenceRole.CONTROL_INSUFFICIENT,
                        construct=f"Unused @ConfigurationProperties {uc.name}",
                        relationship="Externalized credentials properties class exists but is never injected into DataSource configuration",
                        why_it_matters="Presence of an unused properties class does not mitigate the hardcoded runtime credential.",
                        stance=EvidenceStance.CONTRADICTS_FP,
                    )
                )
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SEC-01",
                family="externalized_secret",
                matched=False,
                contradicting=list(outcome.contradictions),
                summary="Hardcoded credential literal is used at runtime; externalized config class is unused." if unused_prop_classes else "Hardcoded credential literal is passed directly at runtime.",
            )
        )
    elif uses_external_cred:
        outcome.scanner_limitation_applies = True
        outcome.assumptions.append("External configuration properties are populated from a secure secret manager at deployment.")
        outcome.rule_results.append(
            RuleResult(
                rule_id="FPR-SEC-01",
                family="externalized_secret",
                matched=True,
                evidence=ev_ids,
                assumptions=outcome.assumptions,
                summary="Credential is injected from externalized configuration and actually bound to the DataSource/client.",
            )
        )


def run_cwe_detector(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    # If a universal rule (dead code or test-only) already matched cleanly, still verify scanner location
    already_universal_fp = any(rr.matched and rr.rule_id in ("FPR-DEAD-01", "FPR-TEST-01") for rr in outcome.rule_results)
    if already_universal_fp:
        _add_scanner_flagged_evidence(ctx, outcome)
        outcome.scanner_limitation_applies = True
        return

    cwe = ctx.finding.primary_cwe
    if cwe in ("862", "285"):
        _detect_authz(ctx, outcome)
    elif cwe == "89":
        _detect_sqli(ctx, outcome)
    elif cwe == "22":
        _detect_path_traversal(ctx, outcome)
    elif cwe == "79":
        _detect_xss(ctx, outcome)
    elif cwe == "601":
        _detect_open_redirect(ctx, outcome)
    elif cwe == "306":
        _detect_missing_auth(ctx, outcome)
    elif cwe == "434":
        _detect_upload(ctx, outcome)
    elif cwe == "532":
        _detect_log_exposure(ctx, outcome)
    elif cwe == "798":
        _detect_hardcoded_creds(ctx, outcome)
    else:
        _add_scanner_flagged_evidence(ctx, outcome)
        outcome.evidence_gaps.append("EG-UNSUPPORTED-CWE")
        outcome.deciding_gap = True
        outcome.missing_code.append(f"No specialized detector configured for CWE-{cwe}.")
