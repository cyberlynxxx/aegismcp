"""Deep tests for Lockfile module."""
import tempfile
from pathlib import Path

from aegismcp.lockfile import (
    Lockfile,
    compute_server_config_hash,
    create_lock_from_config,
    verify_lockfile,
)


def test_lockfile_create():
    """Test creating lockfile from config."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        config_file = tmp_path / "mcp.json"
        config_file.write_text('''
{
    "mcpServers": {
        "test": {
            "command": "python",
            "args": ["server.py"]
        }
    }
}
''', encoding="utf-8")

        lockfile = create_lock_from_config(config_file)
        assert len(lockfile.servers) == 1
        assert "test" in lockfile.servers
        assert lockfile.servers["test"].config_hash is not None

def test_lockfile_save_load():
    """Test saving and loading lockfile."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        config_file = tmp_path / "mcp.json"
        config_file.write_text('{"mcpServers": {}}', encoding="utf-8")

        lockfile = create_lock_from_config(config_file)
        lock_path = tmp_path / "lock.json"
        lockfile.save(lock_path)

        loaded = Lockfile.load(lock_path)
        assert len(loaded.servers) == len(lockfile.servers)

def test_lockfile_verify_match():
    """Test verifying matching config."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        config_file = tmp_path / "mcp.json"
        config_file.write_text('{"mcpServers": {"srv": {"command": "python"}}}', encoding="utf-8")

        lockfile = create_lock_from_config(config_file)
        lock_path = tmp_path / "lock.json"
        lockfile.save(lock_path)

        violations = verify_lockfile(lockfile, config_file)
        assert violations == []

def test_lockfile_verify_mismatch():
    """Test verifying mismatched config."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        config_file = tmp_path / "mcp.json"
        config_file.write_text('{"mcpServers": {"srv": {"command": "python"}}}', encoding="utf-8")

        lockfile = create_lock_from_config(config_file)
        lock_path = tmp_path / "lock.json"
        lockfile.save(lock_path)

        # Modify config
        config_file.write_text('{"mcpServers": {"srv": {"command": "node"}}}', encoding="utf-8")

        violations = verify_lockfile(lockfile, config_file)
        assert len(violations) > 0

def test_compute_config_hash():
    """Test config hash computation."""
    config1 = {"command": "python", "args": [], "env": {}, "url": None}
    config2 = {"command": "python", "args": [], "env": {}, "url": None}
    config3 = {"command": "node", "args": [], "env": {}, "url": None}

    hash1 = compute_server_config_hash(config1)
    hash2 = compute_server_config_hash(config2)
    hash3 = compute_server_config_hash(config3)

    assert hash1 == hash2  # Same config = same hash
    assert hash1 != hash3  # Different config = different hash

def test_lockfile_invalid_json():
    """Test lockfile with invalid JSON returns empty lockfile."""
    with tempfile.TemporaryDirectory() as tmpdir:
        lock_path = Path(tmpdir) / "lock.json"
        lock_path.write_text("{ invalid", encoding="utf-8")

        # Should not raise, returns empty Lockfile
        lockfile = Lockfile.load(lock_path)
        assert lockfile.servers == {}


# Regression tests for hardening (v4.0.1)

def test_lockfile_deeply_nested_json_no_crash():
    """Test that deeply nested JSON lockfile doesn't crash with RecursionError."""
    with tempfile.TemporaryDirectory() as tmpdir:
        lock_path = Path(tmpdir) / "lock.json"

        # Create deeply nested JSON (lockfile format)
        depth = 1500
        content = '{"lockfile_version": "1", "servers": {"a": ' * depth + '{}' + '}}' * depth
        lock_path.write_text(content, encoding="utf-8")

        # Should not raise RecursionError
        lockfile = Lockfile.load(lock_path)
        assert lockfile.servers == {}

def test_lockfile_oversized_file_skipped():
    """Test that oversized lockfile files are skipped gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        lock_path = Path(tmpdir) / "lock.json"

        # Create a file > 2MB
        large_content = '{"lockfile_version": "1", "servers": {"data": "' + 'x' * (3 * 1024 * 1024) + '"}}'
        lock_path.write_text(large_content, encoding="utf-8")

        # Should not crash, should return empty
        lockfile = Lockfile.load(lock_path)
        assert lockfile.servers == {}

def test_lockfile_binary_file_skipped():
    """Test that binary lockfile files are skipped gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        lock_path = Path(tmpdir) / "lock.json"

        # Write binary data with null bytes
        lock_path.write_bytes(b'{"lockfile_version": "1"}\x00invalid')

        # Should not crash, should return empty
        lockfile = Lockfile.load(lock_path)
        assert lockfile.servers == {}

def test_lockfile_invalid_utf8_skipped():
    """Test that invalid UTF-8 lockfile files are handled gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        lock_path = Path(tmpdir) / "lock.json"

        # Write invalid UTF-8 sequence
        lock_path.write_bytes(b'{"lockfile_version": "1"}\xff\xfe')

        # Should not crash, should return empty
        lockfile = Lockfile.load(lock_path)
        assert lockfile.servers == {}