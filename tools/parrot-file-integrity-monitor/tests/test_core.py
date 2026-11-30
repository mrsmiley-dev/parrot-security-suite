import os
import tempfile
import unittest
from pathlib import Path

from parrot_fim.core import check_baseline, initialize_baseline, update_baseline


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.watch = self.root / "watch"
        self.watch.mkdir()
        self.database = self.root / "baseline.db"
        (self.watch / "a.txt").write_text("alpha", encoding="utf-8")
        (self.watch / "b.txt").write_text("beta", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def init(self):
        return initialize_baseline(self.database, [str(self.watch)])

    def test_baseline_and_clean_check(self):
        info = self.init()
        self.assertGreaterEqual(info["entries"], 3)
        result = check_baseline(self.database)
        self.assertFalse(result.changed)
        self.assertFalse(result.errors)

    def test_modified_added_deleted_and_permission_changes(self):
        self.init()
        (self.watch / "a.txt").write_text("changed", encoding="utf-8")
        (self.watch / "new.txt").write_text("new", encoding="utf-8")
        (self.watch / "b.txt").unlink()
        (self.watch / "a.txt").chmod(0o600)
        result = check_baseline(self.database)
        types = {(change.path, change.change_type) for change in result.changes}
        self.assertIn((str(self.watch / "a.txt"), "modified"), types)
        self.assertIn((str(self.watch / "a.txt"), "permission"), types)
        self.assertIn((str(self.watch / "new.txt"), "added"), types)
        self.assertIn((str(self.watch / "b.txt"), "deleted"), types)

    def test_metadata_only_change(self):
        self.init()
        path = self.watch / "a.txt"
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
        result = check_baseline(self.database)
        self.assertTrue(any(change.change_type == "metadata" for change in result.changes))
        self.assertFalse(any(change.change_type == "modified" for change in result.changes))

    def test_symlink_target_change(self):
        target = self.watch / "target.txt"
        target.write_text("target", encoding="utf-8")
        link = self.watch / "link"
        link.symlink_to(target)
        self.init()
        link.unlink()
        link.symlink_to(self.watch / "a.txt")
        result = check_baseline(self.database)
        self.assertTrue(any(change.change_type == "symlink" for change in result.changes))

    def test_excludes_are_respected(self):
        ignored = self.watch / "ignored.log"
        ignored.write_text("ignore", encoding="utf-8")
        initialize_baseline(self.database, [str(self.watch)], excludes=("*.log",))
        ignored.write_text("changed", encoding="utf-8")
        result = check_baseline(self.database)
        self.assertFalse(result.changed)

    def test_update_accepts_current_state(self):
        self.init()
        (self.watch / "a.txt").write_text("changed", encoding="utf-8")
        update_baseline(self.database)
        result = check_baseline(self.database)
        self.assertFalse(result.changed)

    def test_duplicate_init_requires_force(self):
        self.init()
        with self.assertRaises(ValueError):
            self.init()
        info = initialize_baseline(self.database, [str(self.watch)], force=True)
        self.assertGreater(info["entries"], 0)


if __name__ == "__main__":
    unittest.main()
