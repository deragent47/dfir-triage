"""Isolated offline structural tests for Phase 6B Portable USB Build."""

from pathlib import Path
import re


PROJECT_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = PROJECT_ROOT / "build_portable.bat"
START_SCRIPT = PROJECT_ROOT / "start_dfir.bat"
GITIGNORE_FILE = PROJECT_ROOT / ".gitignore"


def test_build_portable_bat_exists_and_uses_safe_paths() -> None:
    assert BUILD_SCRIPT.is_file(), "build_portable.bat must exist in project root"
    content = BUILD_SCRIPT.read_text(encoding="utf-8")

    assert "EnableDelayedExpansion" in content
    assert "%~dp0" in content
    assert r"dist\dfir-triage-portable" in content
    assert "embed-amd64.zip" in content
    assert "3.13.2" in content


def test_build_portable_bat_patches_python313_pth() -> None:
    content = BUILD_SCRIPT.read_text(encoding="utf-8")

    assert "python313._pth" in content
    assert "import site" in content
    assert r"Lib\site-packages" in content
    assert "'..'" in content or '".."' in content


def test_build_portable_bat_installs_requirements_with_target() -> None:
    content = BUILD_SCRIPT.read_text(encoding="utf-8")

    assert "pip install" in content
    assert "--no-cache-dir" in content
    assert "--target" in content
    assert r"backend\requirements.txt" in content
    assert "PORTABLE_OK" in content
    assert "README_PORTABLE.txt" in content


def test_build_portable_bat_copies_app_and_excludes_dev_artifacts() -> None:
    content = BUILD_SCRIPT.read_text(encoding="utf-8")

    # Required payload copies
    assert r'%ROOT_DIR%backend' in content
    assert r'%ROOT_DIR%frontend' in content
    assert r'frontend\vendor' in content
    assert "start_dfir.bat" in content
    assert "run.py" in content

    # Excluded dev/temp directories and files
    for excluded in (
        "__pycache__",
        "tests",
        ".git",
        ".venv",
        "venv",
        "dist",
        ".pytest_cache",
        "*.pyc",
        "*.log",
        ".env",
    ):
        assert excluded in content, f"build_portable.bat must explicitly exclude {excluded}"


def test_start_dfir_bat_prioritizes_embedded_python_and_disables_bytecode() -> None:
    assert START_SCRIPT.is_file(), "start_dfir.bat must exist in project root"
    content = START_SCRIPT.read_text(encoding="utf-8")

    # Bytecode prevention for read-only / USB operation
    assert "PYTHONDONTWRITEBYTECODE=1" in content

    # Embedded Python priority in :detect_python before system Python fallback
    detect_section = content.split(":detect_python", maxsplit=1)[1]
    embedded_pos = detect_section.find(r"%~dp0python\python.exe")
    system_python_pos = detect_section.find("python -B -c")

    assert embedded_pos != -1, "start_dfir.bat must check %~dp0python\\python.exe"
    assert system_python_pos != -1, "start_dfir.bat must retain system python fallback"
    assert embedded_pos < system_python_pos, (
        "Embedded python\\python.exe must have higher priority than system python"
    )

    # Preserve existing smart UAC elevation and dynamic port discovery
    assert "-Verb RunAs" in content
    assert "find_available_port()" in content


def test_gitignore_contains_dist_rule() -> None:
    assert GITIGNORE_FILE.is_file(), ".gitignore must exist in project root"
    lines = [line.strip() for line in GITIGNORE_FILE.read_text(encoding="utf-8").splitlines()]
    assert any(re.fullmatch(r"dist/?", line) for line in lines), ".gitignore must ignore dist/"
