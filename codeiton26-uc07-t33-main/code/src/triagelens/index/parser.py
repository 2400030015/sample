"""Tree-sitter Java code indexer with regex fallback."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import tree_sitter_java as tsjava
from tree_sitter import Language, Node, Parser

_JAVA_LANGUAGE = Language(tsjava.language())

STANDARD_IMPORT_PREFIXES = (
    "java.",
    "javax.",
    "jakarta.",
    "org.springframework.",
    "org.slf4j.",
    "com.zaxxer.hikari.",
    "org.apache.",
    "com.fasterxml.",
    "org.junit.",
)

ENTRY_POINT_ANNOTATIONS = {
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
    "RequestMapping",
    "Scheduled",
    "EventListener",
    "Bean",
}

MAPPING_ANNOTATIONS = {
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
    "RequestMapping",
}


@dataclass
class AnnotationInfo:
    name: str
    args_text: str
    line: int


@dataclass
class ImportInfo:
    raw: str
    symbol: str
    is_standard: bool
    is_local: bool = False
    is_external_unknown: bool = False


@dataclass
class ValueAnnotation:
    property_name: str
    default_value: Optional[str]
    has_default: bool
    target_name: str
    file: str
    line: int


@dataclass
class ParamInfo:
    name: str
    param_type: str
    annotations: list[AnnotationInfo] = field(default_factory=list)


@dataclass
class MethodCall:
    receiver: Optional[str]
    method_name: str
    args_text: str
    line: int
    full_text: str


@dataclass
class FieldInfo:
    name: str
    field_type: str
    modifiers: list[str]
    initializer: Optional[str]
    annotations: list[AnnotationInfo]
    line: int


@dataclass
class MethodInfo:
    name: str
    class_name: str
    file: str
    start_line: int
    end_line: int
    return_type: str
    params: list[ParamInfo]
    annotations: list[AnnotationInfo]
    calls: list[MethodCall]
    body_text: str
    is_entry_point: bool = False
    is_constructor: bool = False
    is_override: bool = False
    url_paths: list[str] = field(default_factory=list)

    @property
    def fqn(self) -> str:
        return f"{self.class_name}.{self.name}"


@dataclass
class ClassInfo:
    name: str
    kind: str  # class | record | interface | enum
    file: str
    package: str
    annotations: list[AnnotationInfo]
    fields: list[FieldInfo]
    methods: list[MethodInfo]
    superclass: Optional[str]
    interfaces: list[str]
    start_line: int
    end_line: int


@dataclass
class FileIndex:
    file: str
    text: str
    lines: list[str]
    package: str
    imports: list[ImportInfo]
    classes: list[ClassInfo]
    value_props: list[ValueAnnotation]
    parsed: bool = True
    fallback_used: bool = False


@dataclass
class CodeIndex:
    files: dict[str, FileIndex]
    classes_by_name: dict[str, ClassInfo]
    methods_by_fqn: dict[str, list[MethodInfo]]
    interfaces: set[str]
    implemented_interfaces: set[str]

    def get_file(self, filename: str) -> Optional[FileIndex]:
        if filename in self.files:
            return self.files[filename]
        # Fallback match by basename
        base = Path(filename).name
        for rel, fi in self.files.items():
            if Path(rel).name == base:
                return fi
        return None


def _node_text(node: Optional[Node], src: bytes) -> str:
    if node is None:
        return ""
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _extract_annotations(node: Node, src: bytes) -> list[AnnotationInfo]:
    anns: list[AnnotationInfo] = []
    for child in node.children:
        if child.type == "modifiers":
            for mod in child.children:
                if mod.type in ("marker_annotation", "annotation"):
                    name_node = mod.child_by_field_name("name")
                    args_node = mod.child_by_field_name("arguments")
                    name = _node_text(name_node, src).split(".")[-1]
                    args_text = _node_text(args_node, src)
                    anns.append(AnnotationInfo(name=name, args_text=args_text, line=mod.start_point[0] + 1))
        elif child.type in ("marker_annotation", "annotation"):
            name_node = child.child_by_field_name("name")
            args_node = child.child_by_field_name("arguments")
            name = _node_text(name_node, src).split(".")[-1]
            args_text = _node_text(args_node, src)
            anns.append(AnnotationInfo(name=name, args_text=args_text, line=child.start_point[0] + 1))
    return anns


def _extract_modifiers(node: Node, src: bytes) -> list[str]:
    mods: list[str] = []
    for child in node.children:
        if child.type == "modifiers":
            for mod in child.children:
                if mod.type not in ("marker_annotation", "annotation"):
                    mods.append(_node_text(mod, src))
    return mods


def _parse_value_expr(expr: str, target_name: str, file_key: str, line: int) -> Optional[ValueAnnotation]:
    m = re.search(r'\$\{([^}:]+)(?::([^}]*))?\}', expr)
    if not m:
        return None
    prop = m.group(1).strip()
    default_val = m.group(2)
    return ValueAnnotation(
        property_name=prop,
        default_value=default_val,
        has_default=default_val is not None,
        target_name=target_name,
        file=file_key,
        line=line,
    )


def _extract_urls_from_mapping(anns: list[AnnotationInfo], class_base_urls: list[str]) -> list[str]:
    paths: list[str] = []
    base = class_base_urls[0] if class_base_urls else ""
    for ann in anns:
        if ann.name in MAPPING_ANNOTATIONS:
            # Look for quoted string literals inside annotation args
            literals = re.findall(r'"([^"]*)"', ann.args_text)
            if not literals:
                paths.append(base or "/")
            else:
                for lit in literals:
                    if ann.name == "RequestMapping" and "value" in ann.args_text and "method" in ann.args_text:
                        paths.append((base.rstrip("/") + "/" + lit.lstrip("/")) if base else lit)
                    elif lit.startswith("/"):
                        paths.append((base.rstrip("/") + "/" + lit.lstrip("/")) if base and not lit.startswith(base) else lit)
                    else:
                        paths.append((base.rstrip("/") + "/" + lit) if base else "/" + lit)
    return paths


def _collect_calls(node: Node, src: bytes) -> list[MethodCall]:
    calls: list[MethodCall] = []

    def walk(cur: Node) -> None:
        if cur.type == "method_invocation":
            name_node = cur.child_by_field_name("name")
            obj_node = cur.child_by_field_name("object")
            args_node = cur.child_by_field_name("arguments")
            mname = _node_text(name_node, src)
            recv = _node_text(obj_node, src) if obj_node else None
            args_text = _node_text(args_node, src)
            calls.append(
                MethodCall(
                    receiver=recv,
                    method_name=mname,
                    args_text=args_text,
                    line=cur.start_point[0] + 1,
                    full_text=_node_text(cur, src),
                )
            )
        elif cur.type == "method_reference":
            text = _node_text(cur, src)
            if "::" in text:
                recv, mname = text.split("::", 1)
                calls.append(
                    MethodCall(
                        receiver=recv.strip(),
                        method_name=mname.strip(),
                        args_text="",
                        line=cur.start_point[0] + 1,
                        full_text=text,
                    )
                )
        for ch in cur.children:
            walk(ch)

    walk(node)
    return calls


def _extract_params(params_node: Optional[Node], src: bytes, file_key: str, value_props: list[ValueAnnotation]) -> list[ParamInfo]:
    params: list[ParamInfo] = []
    if params_node is None:
        return params
    for child in params_node.children:
        if child.type in ("formal_parameter", "spread_parameter"):
            anns = _extract_annotations(child, src)
            type_node = child.child_by_field_name("type")
            name_node = child.child_by_field_name("name")
            ptype = _node_text(type_node, src)
            pname = _node_text(name_node, src)
            if not pname and child.type == "spread_parameter":
                # fallback for varargs
                txt = _node_text(child, src)
                parts = txt.strip().split()
                if len(parts) >= 2:
                    pname = parts[-1]
                    ptype = " ".join(parts[:-1])
            for ann in anns:
                if ann.name == "Value":
                    vp = _parse_value_expr(ann.args_text, pname, file_key, ann.line)
                    if vp:
                        value_props.append(vp)
            params.append(ParamInfo(name=pname, param_type=ptype, annotations=anns))
    return params


def _parse_class_like(
    node: Node,
    src: bytes,
    file_key: str,
    package: str,
    value_props: list[ValueAnnotation],
) -> ClassInfo:
    kind_map = {
        "class_declaration": "class",
        "record_declaration": "record",
        "interface_declaration": "interface",
        "enum_declaration": "enum",
    }
    kind = kind_map.get(node.type, "class")
    anns = _extract_annotations(node, src)
    name_node = node.child_by_field_name("name")
    class_name = _node_text(name_node, src) or Path(file_key).stem

    superclass: Optional[str] = None
    interfaces: list[str] = []
    super_node = node.child_by_field_name("superclass")
    if super_node:
        superclass = _node_text(super_node, src).replace("extends", "").strip()
    iface_node = node.child_by_field_name("interfaces")
    if iface_node:
        raw_ifaces = _node_text(iface_node, src).replace("implements", "").replace("extends", "").strip()
        interfaces = [i.strip().split("<")[0] for i in raw_ifaces.split(",") if i.strip()]

    class_base_urls = _extract_urls_from_mapping(anns, [])
    fields: list[FieldInfo] = []
    methods: list[MethodInfo] = []

    # Record components act as fields
    if kind == "record":
        rec_params = _extract_params(node.child_by_field_name("parameters"), src, file_key, value_props)
        for rp in rec_params:
            fields.append(
                FieldInfo(
                    name=rp.name,
                    field_type=rp.param_type,
                    modifiers=["private", "final"],
                    initializer=None,
                    annotations=rp.annotations,
                    line=node.start_point[0] + 1,
                )
            )

    body_node = node.child_by_field_name("body")
    if body_node:
        for member in body_node.children:
            if member.type == "field_declaration":
                f_anns = _extract_annotations(member, src)
                f_mods = _extract_modifiers(member, src)
                f_type = _node_text(member.child_by_field_name("type"), src)
                for ch in member.children:
                    if ch.type == "variable_declarator":
                        fname = _node_text(ch.child_by_field_name("name"), src)
                        val_node = ch.child_by_field_name("value")
                        f_init = _node_text(val_node, src) if val_node else None
                        fields.append(
                            FieldInfo(
                                name=fname,
                                field_type=f_type,
                                modifiers=f_mods,
                                initializer=f_init,
                                annotations=f_anns,
                                line=member.start_point[0] + 1,
                            )
                        )
                        for ann in f_anns:
                            if ann.name == "Value":
                                vp = _parse_value_expr(ann.args_text, fname, file_key, ann.line)
                                if vp:
                                    value_props.append(vp)
            elif member.type in ("method_declaration", "constructor_declaration"):
                m_anns = _extract_annotations(member, src)
                m_name = _node_text(member.child_by_field_name("name"), src)
                is_ctor = member.type == "constructor_declaration"
                ret_type = "" if is_ctor else _node_text(member.child_by_field_name("type"), src)
                m_params = _extract_params(member.child_by_field_name("parameters"), src, file_key, value_props)
                m_body = member.child_by_field_name("body")
                calls = _collect_calls(m_body, src) if m_body else []
                body_text = _node_text(member, src)

                ann_names = {a.name for a in m_anns}
                class_ann_names = {a.name for a in anns}
                url_paths = _extract_urls_from_mapping(m_anns, class_base_urls)
                is_entry = bool(ann_names & ENTRY_POINT_ANNOTATIONS) or (
                    m_name in ("doFilterInternal", "doFilter", "addResourceHandlers")
                )
                if "RestController" in class_ann_names or "Controller" in class_ann_names:
                    if ann_names & MAPPING_ANNOTATIONS:
                        is_entry = True

                methods.append(
                    MethodInfo(
                        name=m_name,
                        class_name=class_name,
                        file=file_key,
                        start_line=member.start_point[0] + 1,
                        end_line=member.end_point[0] + 1,
                        return_type=ret_type,
                        params=m_params,
                        annotations=m_anns,
                        calls=calls,
                        body_text=body_text,
                        is_entry_point=is_entry,
                        is_constructor=is_ctor,
                        is_override="Override" in ann_names,
                        url_paths=url_paths,
                    )
                )

    return ClassInfo(
        name=class_name,
        kind=kind,
        file=file_key,
        package=package,
        annotations=anns,
        fields=fields,
        methods=methods,
        superclass=superclass,
        interfaces=interfaces,
        start_line=node.start_point[0] + 1,
        end_line=node.end_point[0] + 1,
    )


def _regex_fallback_parse(file_key: str, text: str) -> FileIndex:
    lines = text.splitlines()
    pkg_m = re.search(r"^\s*package\s+([\w.]+);", text, re.M)
    package = pkg_m.group(1) if pkg_m else ""
    imports: list[ImportInfo] = []
    for m in re.finditer(r"^\s*import\s+(?:static\s+)?([\w.*]+);", text, re.M):
        raw = m.group(1)
        is_std = raw.startswith(STANDARD_IMPORT_PREFIXES)
        imports.append(ImportInfo(raw=raw, symbol=raw.split(".")[-1], is_standard=is_std))

    cls_m = re.search(r"\b(class|interface|record|enum)\s+(\w+)", text)
    kind = cls_m.group(1) if cls_m else "class"
    cls_name = cls_m.group(2) if cls_m else Path(file_key).stem
    cls_info = ClassInfo(
        name=cls_name,
        kind=kind,
        file=file_key,
        package=package,
        annotations=[],
        fields=[],
        methods=[],
        superclass=None,
        interfaces=[],
        start_line=1,
        end_line=max(1, len(lines)),
    )
    return FileIndex(
        file=file_key,
        text=text,
        lines=lines,
        package=package,
        imports=imports,
        classes=[cls_info],
        value_props=[],
        parsed=False,
        fallback_used=True,
    )


def parse_java_file(file_key: str, text: str) -> FileIndex:
    parser = Parser(_JAVA_LANGUAGE)
    src = text.encode("utf-8")
    tree = parser.parse(src)
    if tree.root_node.has_error:
        return _regex_fallback_parse(file_key, text)

    lines = text.splitlines()
    package = ""
    imports: list[ImportInfo] = []
    classes: list[ClassInfo] = []
    value_props: list[ValueAnnotation] = []

    for child in tree.root_node.children:
        if child.type == "package_declaration":
            package = _node_text(child, src).replace("package", "").replace(";", "").strip()
        elif child.type == "import_declaration":
            raw = _node_text(child, src).replace("import", "").replace("static", "").replace(";", "").strip()
            is_std = raw.startswith(STANDARD_IMPORT_PREFIXES)
            imports.append(ImportInfo(raw=raw, symbol=raw.split(".")[-1], is_standard=is_std))
        elif child.type in ("class_declaration", "record_declaration", "interface_declaration", "enum_declaration"):
            classes.append(_parse_class_like(child, src, file_key, package, value_props))

    return FileIndex(
        file=file_key,
        text=text,
        lines=lines,
        package=package,
        imports=imports,
        classes=classes,
        value_props=value_props,
        parsed=True,
        fallback_used=False,
    )


def build_code_index(snapshot_dir: Path, java_files: list[Path]) -> CodeIndex:
    files: dict[str, FileIndex] = {}
    classes_by_name: dict[str, ClassInfo] = {}
    methods_by_fqn: dict[str, list[MethodInfo]] = {}
    interfaces: set[str] = set()
    implemented_interfaces: set[str] = set()

    for path in java_files:
        rel = path.relative_to(snapshot_dir).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        fi = parse_java_file(rel, text)
        files[rel] = fi
        for cls in fi.classes:
            classes_by_name[cls.name] = cls
            if cls.kind == "interface":
                interfaces.add(cls.name)
            for iface in cls.interfaces:
                implemented_interfaces.add(iface)
            for m in cls.methods:
                methods_by_fqn.setdefault(m.fqn, []).append(m)

    # Resolve imports: local classes vs unknown external packages
    local_symbols = set(classes_by_name.keys())
    for fi in files.values():
        for imp in fi.imports:
            sym = imp.symbol
            # Check inner class imports like EntitlementService.Action
            parts = imp.raw.split(".")
            if sym in local_symbols or any(p in local_symbols for p in parts):
                imp.is_local = True
            elif not imp.is_standard:
                imp.is_external_unknown = True

    return CodeIndex(
        files=files,
        classes_by_name=classes_by_name,
        methods_by_fqn=methods_by_fqn,
        interfaces=interfaces,
        implemented_interfaces=implemented_interfaces,
    )
