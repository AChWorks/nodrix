import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

import check


def pkg(name, imports=(), test_imports=()):
    return {"Dir": str(check.ROOT / name), "ImportPath": name,
            "Imports": list(imports), "TestImports": list(test_imports)}


GRAPH = [
    pkg("internal/shared"),
    pkg("internal/leaf"),
    pkg("internal/consumer", ["internal/shared"]),
    pkg("cmd/nodrix", ["internal/consumer"]),
    pkg("internal/testonly", test_imports=["internal/consumer"]),
    pkg("packaging/systemd"),
]


class SelectionTests(unittest.TestCase):
    def go(self, paths):
        return check.classify(paths, GRAPH)[0]

    def test_doc_only_never_loads_go_graph(self):
        with patch.object(check, "packages", side_effect=AssertionError("unnecessary Go discovery")):
            self.assertEqual(check.plan(["README.md", "docs/OPERATIONS.md", "achworks.yaml"])["commands"], [])

    def test_leaf_and_transitive(self):
        self.assertEqual(self.go(["internal/leaf/a.go"]), ["./internal/leaf"])
        self.assertEqual(self.go(["internal/shared/a.go"]),
                         ["./cmd/nodrix", "./internal/consumer", "./internal/shared", "./internal/testonly"])

    def test_test_only_and_mixed(self):
        self.assertEqual(self.go(["internal/shared/a_test.go"]), ["./internal/shared"])
        self.assertEqual(self.go(["README.md", "internal/leaf/a.go", "internal/shared/a_test.go"]),
                         ["./internal/leaf", "./internal/shared"])

    def test_embedded_and_configuration(self):
        self.assertEqual(self.go(["cmd/nodrix/panel_assets/panel.html"]), ["./cmd/nodrix"])
        self.assertEqual(self.go(["packaging/systemd/nodrix-agent.service"]), ["./packaging/systemd"])

    def test_dependencies_unknown_and_deleted_package(self):
        for p in ["go.mod", "go.sum", ".github/workflows/check.yml", "internal/removed/a.go"]:
            with self.subTest(path=p):
                self.assertEqual(self.go([p]), ["./..."])
        self.assertTrue(check.classify(["go.mod"], GRAPH)[1])
        self.assertEqual(self.go(["internal/shared/removed/old.go"]), ["./..."])

    def test_packaging_and_selector_independent(self):
        p = check.plan(["packaging/install-release.sh.in", "validation/check.py"], GRAPH)
        self.assertEqual(len(p["commands"]), 2)
        self.assertTrue(all(c[0] == "python3" for c in p["commands"]))
        self.assertEqual(check.plan(["scripts/install-preview.sh"], GRAPH)["commands"],
                         [list(check.PACKAGING)])

    def test_fixture_and_historical(self):
        p = check.plan(["validation/stage-b/paired-receiver.py"], GRAPH)
        self.assertEqual(p["commands"], [["python3", "-B", "validation/stage-b/test-paired-receiver.py"]])
        self.assertEqual(check.plan(["validation/stage-a/local/go.mod"], GRAPH)["commands"], [])
        p = check.plan(["validation/stage-b/installed-process.py"], GRAPH)
        self.assertEqual(p["commands"], [["python3", "-B", "validation/stage-b/test-native-stl-managed.py"]])
        self.assertTrue(any("Opt-in installed-process" in item for item in p["manual"]))
        self.assertEqual(self.go(["cmd/nodrix/panel_assets/notice.md"]), ["./cmd/nodrix"])

    def test_reviewed_native_text_modes_and_mixed(self):
        comment = "internal/shared/a.go"
        catalog = "cmd/nodrix/panel_text.go"
        modes = {comment: "comment_or_format", catalog: "catalog_text"}
        self.assertEqual(check.plan([comment], GRAPH, modes)["commands"], [])
        self.assertEqual(check.plan([catalog], GRAPH, modes)["commands"], [check.CATALOG_CHECK])
        mixed = check.plan([comment, catalog, "internal/leaf/a.go"], GRAPH, modes)
        self.assertEqual(mixed["commands"][0], check.CATALOG_CHECK)
        self.assertIn("./internal/leaf", mixed["commands"][-1])
        self.assertNotIn("./internal/shared", mixed["commands"][-1])
        mixed = check.plan([catalog, "cmd/nodrix/main.go"], GRAPH, modes)
        self.assertNotIn(check.CATALOG_CHECK, mixed["commands"])
        self.assertEqual(check.plan(["validation/impact/main.go"], GRAPH)["commands"],
                         [["go", "test", "./validation/impact"]])

    def test_selector_changes_do_not_self_narrow_or_repeat_full_go_test(self):
        source = "internal/leaf/a.go"
        with patch.object(check, "git", side_effect=AssertionError("unexpected comparator input")):
            self.assertEqual(check.text_modes("base", [source, "validation/impact/main.go"]), {})
            self.assertEqual(check.text_modes("base", [source, "validation/check.py"]), {})
        plan = check.plan(["go.mod", "validation/impact/main.go"], GRAPH)
        self.assertNotIn(["go", "test", "./validation/impact"], plan["commands"])
        self.assertEqual(sum(c[:2] == ["go", "test"] for c in plan["commands"]), 1)

    def test_transitive_fixture_inputs(self):
        for path in ("native-composed-nodes.py", "native-connected-lifecycle.py", "native-unit-lifecycle.py"):
            self.assertEqual(check.plan(["validation/stage-b/" + path], GRAPH)["commands"],
                             [["python3", "-B", "validation/stage-b/test-native-stl-managed.py"]])

    def test_markdown_local_links(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "README.md").write_text("# Start\n[guide](guide.md#section)\n[external](https://example.org)\n```sh\n[example](not-a-file)\n```\n")
            (root / "guide.md").write_text("# Section\n# Section\n[repeat](#section-1)\n")
            with patch.object(check, "ROOT", root), patch.object(check, "git", return_value=b"README.md\0guide.md\0"):
                check.check_links()
                (root / "guide.md").write_text("# Other\n")
                with self.assertRaisesRegex(SystemExit, "Broken local Markdown links"):
                    check.check_links()

    def test_git_diff_deletion_and_untracked(self):
        with patch.object(check, "git", side_effect=[b"old.go\0new.go\0", b"new.go\0untracked.go\0"]):
            self.assertEqual(check.changed("base"), ["new.go", "old.go", "untracked.go"])


if __name__ == "__main__":
    unittest.main()
