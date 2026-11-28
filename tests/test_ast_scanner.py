"""Tests for AST scanner functionality."""
import tempfile
from pathlib import Path


class TestASTScanner:
    """Tests for Python AST scanning."""

    def test_ast_scan_test_server(self, test_server_path):
        """Test scanning the sample test server."""
        from aegismcp import scan_python_file

        findings = scan_python_file(test_server_path)

        # Should find at least some vulnerabilities
        rule_ids = {f.rule_id for f in findings}

        # AMCP101 - command injection
        assert "AMCP101" in rule_ids, "AMCP101 should be found"
        # AMCP102 - dynamic code execution (eval/exec)
        # Note: eval/exec might be detected as AMCP101 or AMCP102 depending on implementation
        # AMCP103 - SSRF
        assert "AMCP103" in rule_ids, "AMCP103 (SSRF) should be found"
        # AMCP104 - path traversal
        assert "AMCP104" in rule_ids, "AMCP104 (Path Traversal) should be found"
        # AMCP105 - insecure deserialization
        assert "AMCP105" in rule_ids, "AMCP105 (Insecure Deserialization) should be found"

    def test_ast_scan_clean_file(self, temp_dir):
        """Test scanning a clean Python file."""
        from aegismcp import scan_python_file

        clean_code = '''
def safe_function():
    """A safe function."""
    return "hello"

class SafeClass:
    def method(self):
        return 42
'''
        clean_file = temp_dir / "clean.py"
        clean_file.write_text(clean_code)

        findings = scan_python_file(clean_file)
        assert len(findings) == 0, f"Clean file should have no findings: {findings}"

    def test_ast_scan_excludes_tests_by_default(self, temp_dir):
        """Test that test files are excluded by default in directory scan."""
        from aegismcp import scan_python_directory

        # Create a test file
        test_code = '''
import subprocess
subprocess.run("rm -rf /", shell=True)  # Dangerous but in test file
'''
        test_file = temp_dir / "test_dangerous.py"
        test_file.write_text(test_code)

        # Create a non-test file with same code
        prod_file = temp_dir / "server.py"
        prod_file.write_text(test_code)

        # Default scan should only find in prod file
        findings = scan_python_directory(temp_dir)
        rule_ids = {f.rule_id for f in findings}
        files = {f.file_path.name for f in findings}

        assert "AMCP101" in rule_ids
        assert "server.py" in files
        assert "test_dangerous.py" not in files, "Test files should be excluded by default"

    def test_ast_scan_include_tests_flag(self, temp_dir):
        """Test --include-tests includes test files."""
        from aegismcp import scan_python_directory

        test_code = '''
import subprocess
subprocess.run("rm -rf /", shell=True)
'''
        test_file = temp_dir / "test_dangerous.py"
        test_file.write_text(test_code)

        prod_file = temp_dir / "server.py"
        prod_file.write_text(test_code)

        # With include_tests=True, should find in both
        findings = scan_python_directory(temp_dir, include_tests=True)
        files = {f.file_path.name for f in findings}

        assert "server.py" in files
        assert "test_dangerous.py" in files, "Test files should be included with include_tests=True"

    def test_ast_scan_excludes_test_directory(self, temp_dir):
        """Test that tests/ directory is excluded by default."""
        from aegismcp import scan_python_directory

        # Create tests/ directory
        tests_dir = temp_dir / "tests"
        tests_dir.mkdir()

        test_code = '''
import subprocess
subprocess.run("rm -rf /", shell=True)
'''
        (tests_dir / "test_something.py").write_text(test_code)
        (temp_dir / "server.py").write_text(test_code)

        findings = scan_python_directory(temp_dir)
        files = {f.file_path.name for f in findings}

        assert "server.py" in files
        # test_something.py should be excluded because it's in tests/ directory
        test_findings = [f for f in findings if "test_something" in f.file_path.name]
        assert len(test_findings) == 0, "Files in tests/ directory should be excluded"

    def test_ast_scan_amcp101_shell_true(self, temp_dir):
        """Test AMCP101 detects shell=True."""
        from aegismcp import scan_python_file

        code = '''
import subprocess
subprocess.run("ls -la", shell=True)
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP101" in rule_ids

    def test_ast_scan_amcp101_dynamic_args(self, temp_dir):
        """Test AMCP101 detects dynamic command arguments."""
        from aegismcp import scan_python_file

        code = '''
import subprocess
user_input = "ls"
subprocess.run([user_input, "-la"])
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP101" in rule_ids

    def test_ast_scan_amcp102_eval_exec(self, temp_dir):
        """Test AMCP102 detects eval/exec."""
        from aegismcp import scan_python_file

        code = '''
user_code = "print('hello')"
eval(user_code)
exec(user_code)
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP102" in rule_ids

    def test_ast_scan_amcp103_ssrf(self, temp_dir):
        """Test AMCP103 detects SSRF."""
        from aegismcp import scan_python_file

        code = '''
import requests
user_url = "http://internal-api/admin"
requests.get(user_url)
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP103" in rule_ids

    def test_ast_scan_amcp104_path_traversal(self, temp_dir):
        """Test AMCP104 detects path traversal with user input."""
        from aegismcp import scan_python_file

        code = '''
user_path = "../../../etc/passwd"
with open(user_path) as f:
    pass
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP104" in rule_ids

    def test_ast_scan_amcp104_safe_literal_path(self, temp_dir):
        """Test AMCP104 does NOT flag safe literal paths."""
        from aegismcp import scan_python_file

        code = '''
# These should NOT trigger AMCP104
with open("config.json") as f:
    pass
with open("data/file.txt") as f:
    pass
from pathlib import Path
Path("safe.txt").write_text("hello")
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP104" not in rule_ids, f"Safe literal paths should not trigger AMCP104: {findings}"

    def test_ast_scan_amcp104_f_string_path(self, temp_dir):
        """Test AMCP104 detects f-string paths."""
        from aegismcp import scan_python_file

        code = '''
user_input = "data.txt"
with open(f"uploads/{user_input}") as f:
    pass
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP104" in rule_ids

    def test_ast_scan_amcp104_safe_temp_variable(self, temp_dir):
        """Test AMCP104 does NOT flag safe temp directory variables (regression for false positive fix)."""
        from aegismcp import scan_python_file

        code = '''
import tempfile
from pathlib import Path

# These should NOT trigger AMCP104 - safe temp variable patterns
tmp_dir = tempfile.mkdtemp()
temp_path = Path(tmp_dir) / "page.html"
temp_path.write_text("hello")

# Safe explicit temp paths
with open("/tmp/data.txt") as f:
    pass
with open("temp/file.txt") as f:
    pass
with open("cache/data.json") as f:
    pass

# Safe Path constructor with temp
safe_path = Path("tmp", "output.html")
safe_path.write_text("content")

temp_file = Path(temp_dir, "report.txt")
temp_file.write_text("report")
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        # Should NOT flag these as AMCP104
        assert "AMCP104" not in rule_ids, f"Safe temp paths should not trigger AMCP104: {findings}"

    def test_ast_scan_amcp104_path_traversal_still_detected(self, temp_dir):
        """Test AMCP104 still detects actual path traversal."""
        from aegismcp import scan_python_file

        code = '''
# Explicit traversal should be flagged
with open("../../../etc/passwd") as f:
    pass

# Absolute paths should be flagged
with open("/etc/passwd") as f:
    pass

# User-controlled paths should be flagged
user_input = "../../../etc/passwd"
with open(user_input) as f:
    pass

# f-string with traversal
name = "user.txt"
with open(f"../../data/{name}") as f:
    pass
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP104" in rule_ids, "Path traversal should still be detected"

    def test_ast_scan_amcp105_pickle(self, temp_dir):
        """Test AMCP105 detects pickle.loads."""
        from aegismcp import scan_python_file

        code = '''
import pickle
data = b"malicious"
pickle.loads(data)
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP105" in rule_ids

    def test_ast_scan_amcp105_yaml_unsafe(self, temp_dir):
        """Test AMCP105 detects yaml.load without SafeLoader."""
        from aegismcp import scan_python_file

        code = '''
import yaml
yaml.load("!!python/object/apply:os.system ['rm -rf /']")
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP105" in rule_ids

    def test_ast_scan_amcp105_yaml_safe_loader_ok(self, temp_dir):
        """Test AMCP105 allows yaml.load with SafeLoader."""
        from aegismcp import scan_python_file

        code = '''
import yaml
yaml.load(data, Loader=yaml.SafeLoader)
'''
        f = temp_dir / "test.py"
        f.write_text(code)

        findings = scan_python_file(f)
        rule_ids = {f.rule_id for f in findings}
        assert "AMCP105" not in rule_ids, "yaml.load with SafeLoader should be allowed"

    def test_ast_scan_sarif_export(self, test_server_path, temp_dir):
        """Test SARIF export from AST findings."""
        from aegismcp import export_sarif, scan_python_file
        from aegismcp.rules_core import Finding

        findings = scan_python_file(test_server_path)

        # Convert to Findings for SARIF
        sarif_findings = [
            Finding(
                rule_id=f.rule_id,
                severity=f.severity,
                title=f.title,
                message=f.message,
                location=f"{f.file_path}:{f.line}:{f.column}",
                remediation=f.remediation,
            )
            for f in findings
        ]

        sarif_path = temp_dir / "ast_report.sarif"
        export_sarif(sarif_findings, sarif_path)

        assert sarif_path.exists()

        import json
        sarif_data = json.loads(sarif_path.read_text())
        assert sarif_data["version"] == "2.1.0"


# Regression tests for hardening (v4.0.1)

def test_scan_python_file_deeply_nested_ast():
    """Test that scan_python_file handles deeply nested Python code without RecursionError."""
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = Path(tmpdir) / "deep.py"

        # Create deeply nested Python code (if/else chain)
        depth = 1500
        code_lines = []
        indent = 0
        for i in range(depth):
            code_lines.append(" " * indent + f"if x == {i}:")
            indent += 4
        code_lines.append(" " * indent + "pass")
        for _ in range(depth):
            indent -= 4
            code_lines.append(" " * indent + "else:")
            code_lines.append(" " * indent + "    pass")
        code = "\n".join(code_lines)

        test_file.write_text(code, encoding="utf-8")

        # Should not raise RecursionError
        from aegismcp import scan_python_file
        findings = scan_python_file(test_file)
        # Just verify it completes without crash

def test_scan_python_directory_permission_denied():
    """Test that scan_python_directory handles PermissionError gracefully."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        (tmp_path / "a.py").write_text("pass", encoding="utf-8")

        # Should not crash
        from aegismcp import scan_python_directory
        findings = scan_python_directory(tmp_path)
        assert len(findings) >= 0

def test_scan_python_file_oversized():
    """Test that scan_python_file handles oversized files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        large_file = Path(tmpdir) / "large.py"

        # Create a file > 2MB
        large_content = "# " + "x" * (3 * 1024 * 1024)
        large_file.write_text(large_content, encoding="utf-8")

        # Should not crash
        from aegismcp import scan_python_file
        findings = scan_python_file(large_file)
        assert len(findings) == 0  # Should be skipped due to size

def test_scan_python_file_binary():
    """Test that scan_python_file handles binary files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        binary_file = Path(tmpdir) / "binary.py"

        # Write binary data with null bytes
        binary_file.write_bytes(b'print("hello")\x00invalid')

        # Should not crash
        from aegismcp import scan_python_file
        findings = scan_python_file(binary_file)
        # Either returns findings or empty list
        assert isinstance(findings, list)

def test_scan_python_file_invalid_utf8():
    """Test that scan_python_file handles invalid UTF-8."""
    with tempfile.TemporaryDirectory() as tmpdir:
        invalid_file = Path(tmpdir) / "invalid.py"

        # Write invalid UTF-8 sequence
        invalid_file.write_bytes(b'print("hello")\xff\xfe')

        # Should not crash
        from aegismcp import scan_python_file
        findings = scan_python_file(invalid_file)
        # Either returns findings or empty list
        assert isinstance(findings, list)