from pathlib import Path
from triagelens.index.parser import build_code_index, parse_java_file


def test_parses_modern_java_records_and_switch_expressions():
    code = """package com.example;
import io.hackathon.sample.ext.ExternalClient;
import org.springframework.beans.factory.annotation.Value;

public record SortSpec(String column, Direction direction) {
    public enum Direction { ASC, DESC }
    public static String map(String k, @Value("${app.mode}") String mode) {
        return switch (k) {
            case "a" -> "col_a";
            default -> "col_b";
        };
    }
}
"""
    fi = parse_java_file("SortSpec.java", code)
    assert fi.parsed is True
    assert fi.fallback_used is False
    assert fi.classes[0].name == "SortSpec"
    assert fi.classes[0].kind == "record"
    assert len(fi.value_props) == 1
    assert fi.value_props[0].property_name == "app.mode"
    assert fi.value_props[0].has_default is False


def test_regex_fallback_on_broken_java():
    broken = "package x;\npublic class Broken { void f( { }\n"
    fi = parse_java_file("Broken.java", broken)
    assert fi.parsed is False
    assert fi.fallback_used is True
    assert fi.classes[0].name == "Broken"


def test_external_unknown_import_detection(tmp_path: Path):
    src = tmp_path / "Svc.java"
    src.write_text(
        "package p;\nimport io.hackathon.sample.Magic;\nimport java.util.List;\npublic class Svc {}\n",
        encoding="utf-8",
    )
    idx = build_code_index(tmp_path, [src])
    imps = idx.files["Svc.java"].imports
    assert any(i.raw == "io.hackathon.sample.Magic" and i.is_external_unknown for i in imps)
    assert any(i.raw == "java.util.List" and i.is_standard and not i.is_external_unknown for i in imps)
