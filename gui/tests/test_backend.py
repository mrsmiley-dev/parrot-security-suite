import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from parrot_gui.backend import (
    ToolError,
    fim_check_args,
    fim_init_args,
    network_snapshot_args,
    password_analyze_args,
    password_generate_args,
    projects_root,
    run_json,
    run_tool,
    tool_directory,
    vulnerability_system_args,
    vulnerability_web_args,
)


class BackendTests(unittest.TestCase):
    def test_command_builders(self):
        self.assertEqual(vulnerability_web_args("http://localhost", deep=True, allow_remote=True), ["web", "http://localhost", "--format", "json", "--deep", "--allow-remote"])
        self.assertEqual(vulnerability_system_args(), ["system", "--format", "json", "--skip-packages"])
        self.assertEqual(password_analyze_args(min_length=16, avoid_terms=["user"]), ["analyze", "--stdin", "--format", "json", "--min-length", "16", "--avoid", "user"])
        self.assertEqual(password_generate_args(mode="password", length=24), ["generate", "--mode", "password", "--count", "1", "--format", "json", "--length", "24"])
        self.assertEqual(network_snapshot_args(no_process=True), ["snapshot", "--format", "json", "--no-process"])
        self.assertEqual(fim_init_args(["."], "base.db", force=True), ["init", ".", "--database", "base.db", "--format", "json", "--force"])
        self.assertEqual(fim_check_args("base.db"), ["check", "--database", "base.db", "--format", "json"])

    def test_projects_root_override(self):
        with patch.dict(os.environ, {"PARROT_PROJECTS_ROOT": "/tmp/parrot-tools"}):
            self.assertEqual(projects_root(), Path("/tmp/parrot-tools"))
            self.assertEqual(tool_directory("network"), Path("/tmp/parrot-tools/parrot-network-traffic-monitor"))

    def test_missing_tool_directory_is_clean_error(self):
        with patch.dict(os.environ, {"PARROT_PROJECTS_ROOT": "/definitely/missing"}):
            with self.assertRaises(ToolError):
                run_tool("network", ["snapshot"])

    def test_run_json_accepts_exit_code_one_for_findings(self):
        completed = subprocess.CompletedProcess([], 1, '{"changed": true}', "")
        with patch("parrot_gui.backend.run_tool", return_value=completed):
            self.assertEqual(run_json("fim", ["check"]), {"changed": True})

    def test_run_json_rejects_invalid_json(self):
        completed = subprocess.CompletedProcess([], 0, "not-json", "")
        with patch("parrot_gui.backend.run_tool", return_value=completed):
            with self.assertRaises(ToolError):
                run_json("network", ["snapshot"])

    def test_icon_assets_exist(self):
        from parrot_gui.assets import asset_path
        self.assertTrue(asset_path("parrot.png").is_file())
        self.assertTrue(asset_path("parrot-256.png").is_file())


if __name__ == "__main__":
    unittest.main()
