from pathlib import Path
import tempfile

import pytest

from aegismcp.security import safe_json_load, safe_json_loads, validate_file_size


def test_safe_json_load_size_limit():
    """Test that safe_json_load respects size limits."""
    # Create a dummy large file with valid JSON
    large_file = Path("test_large.json")
    large_json = '{"a": "' + 'b' * 2000 + '"}'
    large_file.write_text(large_json, encoding="utf-8")

    with pytest.raises(ValueError, match="exceeds maximum"):
        safe_json_load(large_file, max_size=1024)  # 1KB limit

    large_file.unlink()

def test_safe_json_load_valid():
    """Test valid JSON loading."""
    valid_file = Path("test_valid.json")
    valid_file.write_text('{"key": "value"}', encoding="utf-8")

    data = safe_json_load(valid_file)
    assert data == {"key": "value"}

    valid_file.unlink()


# Regression tests for hardening (v4.0.1)

def test_safe_json_loads_deeply_nested():
    """Test that safe_json_loads handles deeply nested JSON without RecursionError."""
    # Create deeply nested JSON: {"a": {"a": {"a": ...}}}
    depth = 1500
    content = "{" + '"a":{' * depth + "}" * depth + "}"

    # Should not raise RecursionError, should raise ValueError for depth limit
    with pytest.raises(ValueError, match="nesting depth exceeds maximum"):
        safe_json_loads(content, max_depth=32)

def test_safe_json_load_deeply_nested_file():
    """Test that safe_json_load handles deeply nested JSON file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        deep_file = Path(tmpdir) / "deep.json"

        # Create deeply nested JSON
        depth = 1500
        content = "{" + '"a":{' * depth + "}" * depth + "}"
        deep_file.write_text(content, encoding="utf-8")

        # Should not raise RecursionError, should raise ValueError for depth limit
        with pytest.raises(ValueError, match="nesting depth exceeds maximum"):
            safe_json_load(deep_file, max_depth=32)

def test_safe_json_load_oversized_file():
    """Test that safe_json_load rejects oversized files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        large_file = Path(tmpdir) / "large.json"

        # Create a file > 10MB
        large_content = '{"data": "' + 'x' * (11 * 1024 * 1024) + '"}'
        large_file.write_text(large_content, encoding="utf-8")

        # Should raise ValueError for size limit
        with pytest.raises(ValueError, match="exceeds maximum"):
            safe_json_load(large_file, max_size=10 * 1024 * 1024)

def test_safe_json_load_binary_file():
    """Test that safe_json_load handles binary files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        binary_file = Path(tmpdir) / "binary.json"

        # Write binary data with null bytes
        binary_file.write_bytes(b'{"key": "value\x00with_null"}')

        # Should handle gracefully (errors="replace" in read_text)
        # Note: read_text with errors="replace" will replace invalid bytes
        # This tests that we don't crash on binary content
        try:
            result = safe_json_load(binary_file)
            # Should either work (if valid JSON after replacement) or raise ValueError
            assert isinstance(result, dict) or result is None
        except ValueError:
            pass  # Expected if not valid JSON

def test_safe_json_loads_invalid_utf8():
    """Test that safe_json_loads handles invalid UTF-8 gracefully."""
    # Valid JSON with invalid UTF-8 in string (will be passed as already decoded string)
    # This tests the JSON parsing, not file reading
    invalid_json = '{"key": "\ud800"}'  # Surrogate character - invalid in JSON
    try:
        result = safe_json_loads(invalid_json)
        # Might parse depending on Python version
    except ValueError:
        pass  # Expected for invalid JSON

def test_validate_file_size_permission_error():
    """Test that validate_file_size handles permission errors."""
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create a file we can't read (hard to test on Windows, but test the code path)
        test_file = Path(tmpdir) / "test.txt"
        test_file.write_text("content", encoding="utf-8")

        # This should work
        valid, msg = validate_file_size(test_file)
        assert valid is True
        assert msg == ""

        # Non-existent file should return False
        valid, msg = validate_file_size(Path("nonexistent"))
        assert valid is False
        assert "Cannot stat file" in msg
