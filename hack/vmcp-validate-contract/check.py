# SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Opt-in black-box contract proposal for ToolHive issue #7390."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

# Deliberately synthetic. The binaries validate files; no MCP servers are started.
VALID = """\
name: contract-fixture-name
groupRef: contract-fixture-group
incomingAuth:
  type: anonymous
outgoingAuth:
  source: inline
  default:
    type: unauthenticated
  backends:
    auth-fixture:
      type: header_injection
      headerInjection:
        headerName: X-Contract-Fixture
        headerValueEnv: THV_CONTRACT_FIXTURE_VALUE
aggregation:
  conflictResolution: prefix
  conflictResolutionConfig:
    prefixFormat: "{workload}_"
backends:
  - name: backend-fixture
    url: https://vmcp-contract.invalid/mcp
    transport: streamable-http
  - name: another-backend-fixture
    url: https://vmcp-contract-two.invalid/mcp
    transport: streamable-http
"""
VALUE = "contract-fixture-synthetic-value"
ZERO = VALID.split("  backends:", 1)[0] + """\
aggregation:
  conflictResolution: prefix
  conflictResolutionConfig:
    prefixFormat: "{workload}_"
"""
INVALID = VALID.replace("groupRef: contract-fixture-group\n", "", 1)
MALFORMED = "contract-malformed-fixture: [\n"

CASES = (
    ("valid", True, None, "configuration is valid"),
    ("zero", True, None, "configuration is valid"),
    ("missing", False, "load_error", "configuration loading failed"),
    ("malformed", False, "load_error", "configuration loading failed"),
    ("semantic", False, "validation_error", "group reference is required"),
)


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def reject_non_json_constant(value):
    raise ValueError(f"not a JSON constant: {value}")


class Contract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="toolhive-validate-")
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.files = {name: self.home / f"{name}.yaml" for name, *_ in CASES}
        for name, content in (("valid", VALID), ("zero", ZERO),
                              ("semantic", INVALID), ("malformed", MALFORMED)):
            self.files[name].write_text(content, encoding="utf-8")

    def invoke(self, command, name, *flags):
        env = {
            **os.environ,
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "APPDATA": str(self.home),
            "LOCALAPPDATA": str(self.home),
            "XDG_CONFIG_HOME": str(self.home),
            "XDG_CACHE_HOME": str(self.home),
            "XDG_DATA_HOME": str(self.home),
            "XDG_STATE_HOME": str(self.home),
            "THV_CONTRACT_FIXTURE_VALUE": VALUE,
        }
        return subprocess.run(
            [*command, "--config", str(self.files[name]), *flags],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=20,
            env=env,
        )

    def assert_exit(self, result, valid):
        self.assertGreaterEqual(result.returncode, 0, "binary terminated by a signal")
        if valid:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)

    def assert_no_fixture_values(self, result, name):
        # Check both streams: Cobra/root CLI logs must not undo stdout sanitization.
        for stream in (result.stdout, result.stderr):
            for value in (
                VALUE, "THV_CONTRACT_FIXTURE_VALUE", "X-Contract-Fixture",
                "contract-fixture-name", "contract-fixture-group", "auth-fixture",
                "backend-fixture", "vmcp-contract.invalid", "vmcp-contract-two.invalid",
                "contract-malformed-fixture",
                str(self.files[name]),
                str(self.files[name]).replace("\\", "\\\\"),
            ):
                self.assertNotIn(value, stream)

    def assert_payload(self, obj, case, valid, code):
        self.assertIsInstance(obj, dict)
        self.assertIs(obj.get("valid"), valid)  # JSON true/false, not numeric 1/0.
        if ARGS.success != "undecided" and valid:
            expected = {"valid": True}
            if ARGS.success == "counts":
                # Static backend and outgoing-auth override are separate concepts.
                counts = {"valid": (2, 1), "zero": (0, 0)}
                backend_count, override_count = counts[case]
                expected["summary"] = {
                    "backend_count": backend_count,
                    "backend_auth_override_count": override_count,
                }
            self.assertEqual(obj, expected)
            if ARGS.success == "counts":
                for count in obj["summary"].values():
                    self.assertIs(type(count), int)
        if ARGS.failure != "undecided" and not valid:
            expected = {"valid": False}
            if ARGS.failure == "flat":
                expected["code"] = code
            else:
                expected["errors"] = [{"code": code}]
            self.assertEqual(obj, expected)

    def test_default_text_contract(self):
        for command in COMMANDS:
            for name, valid, _, fragment in CASES:
                with self.subTest(entrypoint=command[-2:], case=name):
                    result = self.invoke(command, name)
                    self.assert_exit(result, valid)
                    self.assertIn(fragment, (result.stdout + result.stderr).lower())

    def test_explicit_text_preserves_default_behavior(self):
        for command in COMMANDS:
            for name, valid, _, fragment in CASES:
                with self.subTest(entrypoint=command[-2:], case=name):
                    result = self.invoke(command, name, "--format", "text")
                    self.assert_exit(result, valid)
                    self.assertIn(fragment, (result.stdout + result.stderr).lower())

    def test_invalid_format_is_a_usage_error_not_a_validation_result(self):
        for command in COMMANDS:
            for name in ("valid", "missing"):
                with self.subTest(entrypoint=command[-2:], case=name):
                    result = self.invoke(command, name, "--format", "not-a-format")
                    self.assert_exit(result, False)
                    self.assertEqual(result.stdout.strip(), "")
                    diagnostic = result.stderr.lower()
                    self.assertIn("not-a-format", diagnostic)
                    self.assertNotIn("configuration is valid", diagnostic)
                    self.assertNotIn("configuration loading failed", diagnostic)
                    self.assert_no_fixture_values(result, name)

    def test_json_contract(self):
        for name, valid, code, _ in CASES:
            modes = [("--format", "json")]
            if name == "valid":
                modes.append(("--debug", "--format", "json"))
            for flags in modes:
                results = []
                for command in COMMANDS:
                    with self.subTest(entrypoint=command[-2:], case=name, flags=flags):
                        result = self.invoke(command, name, *flags)
                        self.assert_exit(result, valid)
                        self.assert_no_fixture_values(result, name)
                        try:
                            obj = json.loads(
                                result.stdout, object_pairs_hook=unique_object,
                                parse_constant=reject_non_json_constant,
                            )
                        except ValueError as err:
                            self.fail(f"expected exactly one JSON document on stdout: {err}")
                        self.assert_payload(obj, name, valid, code)
                        results.append(obj)
                if len(results) == len(COMMANDS):
                    with self.subTest(case=name, flags=flags, parity=True):
                        self.assertEqual(*results)


def main():
    global ARGS, COMMANDS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--thv", required=True, type=Path)
    parser.add_argument("--vmcp", required=True, type=Path)
    parser.add_argument("--json", action="store_true", help="run proposed JSON behaviors")
    parser.add_argument("--success", choices=("undecided", "minimal", "counts"), default="undecided")
    parser.add_argument("--failure", choices=("undecided", "flat", "list"), default="undecided")
    ARGS = parser.parse_args()
    if not ARGS.json and (ARGS.success != "undecided" or ARGS.failure != "undecided"):
        parser.error("--success and --failure require --json")
    COMMANDS = (
        (str(ARGS.thv.resolve()), "vmcp", "validate"),
        (str(ARGS.vmcp.resolve()), "validate"),
    )
    for command in COMMANDS:
        if not Path(command[0]).is_file():
            parser.error(f"binary not found: {command[0]}")
    suite = unittest.TestSuite([Contract("test_default_text_contract")])
    if ARGS.json:
        suite.addTests(Contract(name) for name in (
            "test_json_contract",
            "test_explicit_text_preserves_default_behavior",
            "test_invalid_format_is_a_usage_error_not_a_validation_result",
        ))
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
