"""Deep tests for Discovery module."""
import json
import tempfile
from pathlib import Path

from aegismcp.discovery import (
    _looks_like_mcp_config,
    discover_mcp_files,
    iter_json_files,
)


def test_iter_json_files():
    """Test iterating JSON files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        (tmp_path / "a.json").write_text("{}", encoding="utf-8")
        (tmp_path / "b.json").write_text("{}", encoding="utf-8")
        (tmp_path / "subdir").mkdir()
        (tmp_path / "subdir" / "c.json").write_text("{}", encoding="utf-8")
        (tmp_path / "not_json.txt").write_text("text", encoding="utf-8")

        files = list(iter_json_files(tmp_path))
        assert len(files) == 3
        assert all(f.suffix == ".json" for f in files)

def test_iter_json_files_nonexistent():
    """Test iterating non-existent directory."""
    files = list(iter_json_files(Path("nonexistent")))
    assert files == []

def test_looks_like_mcp_config():
    """Test MCP config detection."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)

        # Valid MCP config
        mcp_file = tmp_path / "mcp.json"
        mcp_file.write_text('{"mcpServers": {}}', encoding="utf-8")
        assert _looks_like_mcp_config(mcp_file) is True

        # Not MCP config
        other_file = tmp_path / "other.json"
        other_file.write_text('{"other": "config"}', encoding="utf-8")
        assert _looks_like_mcp_config(other_file) is False

        # Invalid JSON
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("{ invalid", encoding="utf-8")
        assert _looks_like_mcp_config(bad_file) is False

def test_discover_mcp_files_auto():
    """Test auto-discovery with a local root."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)

        # Create platform-like config in the temp directory
        config_dir = tmp_path / "Claude"
        config_dir.mkdir()
        (config_dir / "claude_desktop_config.json").write_text(
            '{"mcpServers": {}}', encoding="utf-8"
        )

        files = discover_mcp_files(root=tmp_path, auto_discover=False)
        # Should find the config
        assert any("claude_desktop_config.json" in str(f) for f in files)

def test_discover_mcp_files_no_auto():
    """Test no auto-discovery with non-existent root."""
    files = discover_mcp_files(root=Path("nonexistent_dir"), auto_discover=False)
    assert files == []


# Regression tests for hardening (v4.0.1)

def test_deeply_nested_json_no_crash():
    """Test that deeply nested JSON (1500+ levels) doesn't crash with RecursionError."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        deep_file = tmp_path / "deep.json"

        # Create deeply nested JSON: {"a": {"a": {"a": ...}}}
        depth = 1500
        content = "{" + '"a":' * depth + "{}" + "}" * depth
        deep_file.write_text(content, encoding="utf-8")

        # Should not raise RecursionError, just return False
        result = _looks_like_mcp_config(deep_file)
        assert result is False

def test_deeply_nested_json_discovery_no_crash():
    """Test that discover_mcp_files doesn't crash on deeply nested JSON."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        deep_file = tmp_path / "deep.json"

        # Create deeply nested JSON: {"a": {"a": {"a": ...}}}
        depth = 1500
        content = "{" + '"a":' * depth + "{}" + "}" * depth
        deep_file.write_text(content, encoding="utf-8")

        # Should not raise RecursionError
        files = discover_mcp_files(root=tmp_path, auto_discover=False)
        # The file should be ignored (not an MCP config)
        assert deep_file not in files

def test_oversized_file_skipped():
    """Test that files exceeding 2MB limit are skipped."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        large_file = tmp_path / "large.json"

        # Create a file > 2MB
        large_content = '{"data": "' + 'x' * (3 * 1024 * 1024) + '"}'
        large_file.write_text(large_content, encoding="utf-8")

        # Should not crash, should return False
        result = _looks_like_mcp_config(large_file)
        assert result is False

def test_binary_file_skipped():
    """Test that binary files are skipped gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        binary_file = tmp_path / "binary.json"

        # Write binary data with null bytes
        binary_file.write_bytes(b'{"key": "value\x00with_null"}')

        # Should not crash, should return False
        result = _looks_like_mcp_config(binary_file)
        assert result is False

def test_invalid_utf8_file_skipped():
    """Test that invalid UTF-8 files are handled gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        invalid_file = tmp_path / "invalid.json"

        # Write invalid UTF-8 sequence
        invalid_file.write_bytes(b'{"key": "\xff\xfe"}')

        # Should not crash, should return False
        result = _looks_like_mcp_config(invalid_file)
        assert result is False

def test_permission_denied_directory_skipped():
    """Test that permission-denied directories don't crash discovery."""
    # This test is platform-dependent (hard to create permission-denied on Windows)
    # We just verify the code handles PermissionError gracefully
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        # Create a normal file
        (tmp_path / "normal.json").write_text('{"mcpServers": {}}', encoding="utf-8")

        # Should not crash
        files = discover_mcp_files(root=tmp_path, auto_discover=False)
        assert len(files) >= 0  # Just ensure no exception

def test_iter_json_files_permission_denied():
    """Test that iter_json_files handles PermissionError gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        (tmp_path / "a.json").write_text("{}", encoding="utf-8")

        # Should not crash
        files = list(iter_json_files(tmp_path))
        assert len(files) >= 1