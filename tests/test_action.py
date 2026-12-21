"""The reusable action's contract: the metadata parses, and its command is the CLI's.

`action.yml` is a composite action that runs `ghaudit.py`. It is only usable if
the metadata is valid, the `path` input reaches the CLI argument that expects
it, and the step fails exactly when the CLI exits non-zero. These tests read
`action.yml` with ghaudit's own parser — no PyYAML, no network.
"""

import os
import re
import shlex
import subprocess
import sys
import unittest

from ghaudit import cli
from ghaudit.parser import Map, ParseError, Seq, parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ACTION = os.path.join(ROOT, "action.yml")
README = os.path.join(ROOT, "README.md")
WORKFLOWS = os.path.join(HERE, "fixtures", "workflows")
CLEAN = os.path.join(WORKFLOWS, "gha01-fixed.yml")
FLAGGED = os.path.join(WORKFLOWS, "gha01-bad.yml")


def action_node():
    with open(ACTION, "r", encoding="utf-8") as handle:
        return parse(handle.read())


def steps():
    node = action_node()
    runs = node.get("runs")
    node_steps = runs.get("steps") if isinstance(runs, Map) else None
    return [step for step in node_steps if isinstance(step, Map)] if isinstance(node_steps, Seq) else []


def step_command(step, target):
    """The argv the runner would hand to the shell, with `path` set to target."""
    text = str(step.get("run"))
    env = step.get("env")
    if isinstance(env, Map):
        for key, value in env.items():
            resolved = str(value).replace("${{ inputs.path }}", target).replace(
                "${{ github.action_path }}", ROOT
            )
            text = text.replace("${%s}" % key, resolved).replace("$%s" % key, resolved)
    text = text.replace("${{ github.action_path }}", ROOT).replace("${{ inputs.path }}", target)
    argv = shlex.split(text)
    # The action says `python3`; run the interpreter that is running the tests.
    if argv and argv[0] in ("python3", "python"):
        argv[0] = sys.executable
    return argv


class ActionMetadata(unittest.TestCase):
    def test_action_yml_parses_and_declares_the_fields_github_requires(self):
        node = action_node()
        self.assertIsInstance(node, Map)
        self.assertTrue(str(node.get("name", "")).strip())
        self.assertTrue(str(node.get("description", "")).strip())
        runs = node.get("runs")
        self.assertIsInstance(runs, Map)
        self.assertEqual(str(runs.get("using")), "composite")

    def test_the_path_input_is_declared_with_a_default(self):
        inputs = action_node().get("inputs")
        self.assertIsInstance(inputs, Map)
        self.assertIn("path", inputs)
        spec = inputs["path"]
        self.assertIsInstance(spec, Map)
        self.assertTrue(str(spec.get("description", "")).strip())
        self.assertTrue(str(spec.get("default", "")).strip())

    def test_every_step_has_a_shell_and_a_command(self):
        found = steps()
        self.assertTrue(found)
        for step in found:
            self.assertTrue(str(step.get("shell", "")).strip())
            self.assertTrue(str(step.get("run", "")).strip())

    def test_every_input_the_action_reads_is_one_it_declares(self):
        declared = set(action_node()["inputs"].keys())
        used = set()
        for step in steps():
            for key in ("run", "env"):
                node = step.get(key)
                texts = [str(v) for v in node.values()] if isinstance(node, Map) else [str(node or "")]
                for text in texts:
                    used.update(re.findall(r"\$\{\{\s*inputs\.([\w-]+)\s*\}\}", text))
        self.assertTrue(used)
        self.assertEqual(used - declared, set(), "action.yml reads an input it does not declare")


class ActionCommand(unittest.TestCase):
    def test_the_command_is_one_the_cli_parser_accepts(self):
        for step in steps():
            argv = step_command(step, WORKFLOWS)
            self.assertTrue(argv[1].endswith("ghaudit.py"), argv)
            self.assertTrue(os.path.isfile(argv[1]), argv[1])
            args = cli.build_parser().parse_args(argv[2:])
            self.assertEqual(args.path, WORKFLOWS)

    def test_the_path_input_reaches_the_cli_positional_path(self):
        for step in steps():
            target = os.path.join(WORKFLOWS, "gha01-bad.yml")
            args = cli.build_parser().parse_args(step_command(step, target)[2:])
            self.assertEqual(args.path, target)

    def test_the_step_fails_when_findings_exist_and_passes_when_clean(self):
        for step in steps():
            flagged = subprocess.run(
                step_command(step, FLAGGED), cwd=ROOT, capture_output=True, text=True
            )
            self.assertEqual(flagged.returncode, 1, flagged.stdout + flagged.stderr)
            self.assertIn("FLAG for review", flagged.stdout)
            clean = subprocess.run(
                step_command(step, CLEAN), cwd=ROOT, capture_output=True, text=True
            )
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)

    def test_a_path_that_does_not_exist_fails_the_step_too(self):
        for step in steps():
            missing = subprocess.run(
                step_command(step, os.path.join(WORKFLOWS, "no-such-dir")),
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)


class ReadmeSnippet(unittest.TestCase):
    def test_readme_shows_a_uses_snippet_with_the_declared_input(self):
        with open(README, "r", encoding="utf-8") as handle:
            readme = handle.read()
        block = re.search(
            r"(?m)^```yaml\n(- uses: tariqsumatri82/gha-security-auditor@\S+\n(?:  [^\n]*\n)+)```", readme
        )
        self.assertIsNotNone(block, "README has no `uses:` snippet for the action")
        lines = block.group(1).rstrip("\n").split("\n")
        self.assertEqual(len(lines), 3, "the snippet is meant to be three lines: %r" % lines)
        with_block = parse(block.group(1))
        self.assertIsInstance(with_block, Seq)
        spec = with_block[0]
        self.assertIn("with", spec)
        declared = action_node()["inputs"]
        for key in spec["with"].keys():
            self.assertIn(key, declared, "README passes an input action.yml does not declare")


if __name__ == "__main__":
    unittest.main()
