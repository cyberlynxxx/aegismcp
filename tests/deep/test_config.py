"""Deep tests for Config module."""
import tempfile
from pathlib import Path

from aegismcp.config import Config


def test_config_load_nonexistent():
    """Test loading non-existent config returns defaults."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config = Config.load(Path(tmpdir) / "nonexistent.yaml")
        assert config.fail_on == "HIGH"
        assert config.auto_discover is True

def test_config_load_valid():
    """Test loading valid config."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"
        config_file.write_text("""
fail_on: "CRITICAL"
auto_discover: false
ignore_paths:
  - "*.test.json"
""", encoding="utf-8")

        config = Config.load(config_file)
        assert config.fail_on == "CRITICAL"
        assert config.auto_discover is False
        assert "*.test.json" in config.ignore_paths

def test_config_should_ignore():
    """Test ignore pattern matching."""
    config = Config(
        fail_on="HIGH",
        auto_discover=True,
        ignore_paths=["*.test.json", "test*"]
    )

    # Match file name
    assert config.should_ignore(Path("test_file.json")) is True
    assert config.should_ignore(Path("test.json")) is True
    assert config.should_ignore(Path("normal.json")) is False
    # test* matches test.json and test_file.json but not subdir/test.json due to path.match behavior

def test_config_edge_cases():
    """Test config edge cases."""
    # Empty config
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"
        config_file.write_text("", encoding="utf-8")
        config = Config.load(config_file)
        assert config.fail_on == "HIGH"

    # Invalid YAML
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"
        config_file.write_text("invalid: [", encoding="utf-8")
        # Should not crash
        config = Config.load(config_file)
        assert config.fail_on == "HIGH"


# Regression tests for hardening (v4.0.1)

def test_config_deeply_nested_yaml_no_crash():
    """Test that deeply nested YAML doesn't crash with RecursionError."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"

        # Create deeply nested YAML
        depth = 1500
        content = "a: " * depth + "value\n" + "  " * depth
        config_file.write_text(content, encoding="utf-8")

        # Should not raise RecursionError
        config = Config.load(config_file)
        assert config.fail_on == "HIGH"  # Defaults

def test_config_oversized_file_skipped():
    """Test that config files exceeding 2MB limit are skipped gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"

        # Create a file > 2MB
        large_content = "fail_on: " + '"' + 'x' * (3 * 1024 * 1024) + '"\n'
        config_file.write_text(large_content, encoding="utf-8")

        # Should not crash, should return defaults
        config = Config.load(config_file)
        assert config.fail_on == "HIGH"

def test_config_binary_file_skipped():
    """Test that binary config files are skipped gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"

        # Write binary data with null bytes
        config_file.write_bytes(b'fail_on: "HIGH"\x00invalid')

        # Should not crash, should return defaults
        config = Config.load(config_file)
        assert config.fail_on == "HIGH"

def test_config_invalid_utf8_file_skipped():
    """Test that invalid UTF-8 config files are handled gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config_file = Path(tmpdir) / "aegismcp.yaml"

        # Write invalid UTF-8 sequence
        config_file.write_bytes(b'fail_on: "HIGH"\xff\xfe')

        # Should not crash, should return defaults
        config = Config.load(config_file)
        assert config.fail_on == "HIGH"