import subprocess
import sys
import unittest

from test_wirezap_cli import ROOT


COMMANDS = {
    "tools.wirezap": [],
    "tools.wirezap.compare": ["baseline", "followup"],
    "tools.wirezap.draft": ["--finding", "selected"],
}
CANARY = "/customers/secret-argument-canary"


def invoke(module, *args):
    return subprocess.run(
        [sys.executable, "-m", module, *args], cwd=ROOT,
        input=b"", capture_output=True, timeout=10,
    )


class PrivateCommandArgumentsTest(unittest.TestCase):
    def assert_usage_error(self, module, args):
        result = invoke(module, *args)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"secret-argument-canary", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertIn(b"usage:", result.stderr)
        self.assertIn(module.encode(), result.stderr)
        return result.stderr

    def test_unknown_arguments_attached_values_and_extra_paths_are_private(self):
        for module, required in COMMANDS.items():
            for extra in (
                ["--unknown=" + CANARY],
                ["--help=" + CANARY],
                ["-h=" + CANARY],
                ["first-extra-record", CANARY],
                ["--typo=\n\x1b[31m" + CANARY + "\x1b[0m"],
            ):
                with self.subTest(module=module, extra=extra):
                    stderr = self.assert_usage_error(module, required + extra)
                    self.assertNotIn(b"\x1b[31m", stderr)

    def test_long_option_names_must_be_spelled_out(self):
        for module, extra in (
            ("tools.wirezap", ["--ha", CANARY]),
            ("tools.wirezap", ["--h=" + CANARY]),
            ("tools.wirezap.compare", ["--before-ha", CANARY]),
            ("tools.wirezap.compare", ["--require-contex"]),
            ("tools.wirezap.compare", ["--require-context=" + CANARY]),
            ("tools.wirezap.draft", ["--findin=" + CANARY]),
        ):
            with self.subTest(module=module, extra=extra):
                self.assert_usage_error(module, COMMANDS[module] + extra)

    def test_missing_values_and_command_help(self):
        for module, option in (
            ("tools.wirezap", "--har"),
            ("tools.wirezap.compare", "--before-har"),
            ("tools.wirezap.draft", "--finding"),
        ):
            with self.subTest(module=module):
                self.assert_usage_error(module, COMMANDS[module] + [option])
                help_text = invoke(module, "--help")
                self.assertEqual((help_text.returncode, help_text.stderr), (0, b""))
                self.assertIn(option.encode(), help_text.stdout)
                self.assertIn(module.encode(), help_text.stdout)

    def test_invalid_combination_hint_uses_only_fixed_labels(self):
        stderr = self.assert_usage_error("tools.wirezap", ["--route-diagnostics", CANARY])
        self.assertIn(b"--route-diagnostics requires --har", stderr)


if __name__ == "__main__":
    unittest.main()
