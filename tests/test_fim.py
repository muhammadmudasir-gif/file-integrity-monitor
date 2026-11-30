import contextlib, hashlib, io, json, os, shutil, stat, sys, tempfile, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import fim  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "proj")
        os.makedirs(self.root)
        self.base = os.path.join(self.tmp, "base.json")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def w(self, rel, data="x", mode="w"):
        p = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, mode) as f:
            f.write(data)
        return p

    def init(self, excludes=()):
        files, errs = fim.scan(self.root, excludes)
        fim.save_baseline(self.base, self.root, files, excludes)
        return files

    def check(self, excludes=()):
        b = fim.load_baseline(self.base)
        files, errs = fim.scan(self.root, excludes)
        return fim.compare(b["files"], files), errs

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fim.main(list(argv))
        return code, out.getvalue(), err.getvalue()


class TestHashing(Base):
    def test_matches_hashlib(self):
        p = self.w("a.bin", "hello world")
        self.assertEqual(fim.hash_file(p), hashlib.sha256(b"hello world").hexdigest())

    def test_empty_file(self):
        p = self.w("e", "")
        self.assertEqual(fim.hash_file(p), hashlib.sha256(b"").hexdigest())

    def test_large_file_streams_correctly(self):
        p = os.path.join(self.root, "big.bin")
        h = hashlib.sha256()
        with open(p, "wb") as f:
            for i in range(25):
                block = bytes([i]) * (1024 * 1024 + 7)  # not a multiple of the chunk size
                f.write(block); h.update(block)
        self.assertEqual(fim.hash_file(p), h.hexdigest())

    def test_tiny_chunk_same_result(self):
        p = self.w("a", "abcdefghij" * 100)
        self.assertEqual(fim.hash_file(p, chunk=3), fim.hash_file(p))


class TestDetection(Base):
    def test_clean_has_no_changes(self):
        self.w("a.txt", "1"); self.w("d/b.txt", "2"); self.init()
        d, e = self.check()
        self.assertEqual(fim.summarize(d), 0); self.assertEqual(e, [])

    def test_modified(self):
        self.w("a.txt", "1"); self.init(); self.w("a.txt", "2")
        self.assertEqual(self.check()[0]["modified"], ["a.txt"])

    def test_one_byte_change_detected(self):
        self.w("a", "A" * 5000); self.init(); self.w("a", "A" * 4999 + "B")
        self.assertEqual(self.check()[0]["modified"], ["a"])

    def test_same_size_different_content(self):
        self.w("a", "aaaa"); self.init(); self.w("a", "bbbb")
        self.assertEqual(self.check()[0]["modified"], ["a"])

    def test_mtime_only_change_is_not_a_modification(self):
        p = self.w("a", "same"); self.init(); os.utime(p, (1, 1))
        self.assertEqual(fim.summarize(self.check()[0]), 0)

    def test_added_and_deleted(self):
        self.w("a", "1"); self.w("b", "2"); self.init()
        os.remove(os.path.join(self.root, "a")); self.w("c", "3")
        d, _ = self.check()
        self.assertEqual((d["added"], d["deleted"], d["moved"]), (["c"], ["a"], []))

    def test_rename_is_move_not_add_plus_delete(self):
        self.w("old.txt", "content"); self.init()
        os.rename(os.path.join(self.root, "old.txt"), os.path.join(self.root, "new.txt"))
        d, _ = self.check()
        self.assertEqual(d["moved"], [{"from": "old.txt", "to": "new.txt"}])
        self.assertEqual((d["added"], d["deleted"]), ([], []))

    def test_move_across_folders(self):
        self.w("a/f.txt", "payload"); self.init()
        os.makedirs(os.path.join(self.root, "b")); os.rename(os.path.join(self.root, "a", "f.txt"), os.path.join(self.root, "b", "f.txt"))
        self.assertEqual(self.check()[0]["moved"], [{"from": "a/f.txt", "to": "b/f.txt"}])

    def test_move_plus_edit_is_delete_plus_add(self):
        self.w("a", "one"); self.init()
        os.remove(os.path.join(self.root, "a")); self.w("b", "two")
        d, _ = self.check()
        self.assertEqual((d["moved"], d["added"], d["deleted"]), ([], ["b"], ["a"]))

    def test_empty_files_never_paired_as_moves(self):
        self.w("a", ""); self.init(); os.remove(os.path.join(self.root, "a")); self.w("b", "")
        d, _ = self.check()
        self.assertEqual((d["moved"], d["added"], d["deleted"]), ([], ["b"], ["a"]))

    def test_duplicate_content_pairs_one_to_one(self):
        self.w("a", "dup"); self.w("b", "dup"); self.init()
        os.remove(os.path.join(self.root, "a")); os.remove(os.path.join(self.root, "b"))
        self.w("c", "dup"); self.w("d", "dup"); self.w("e", "dup")
        d, _ = self.check()
        self.assertEqual(len(d["moved"]), 2)
        self.assertEqual(len(d["added"]), 1)
        self.assertEqual(d["deleted"], [])

    def test_case_change_on_content_detected(self):
        self.w("A.txt", "x"); self.init(); os.remove(os.path.join(self.root, "A.txt")); self.w("a.txt", "y")
        self.assertTrue(fim.summarize(self.check()[0]) >= 1)

    def test_unicode_and_spaces_in_names(self):
        for n in ["résumé final.txt", "日本語/ファイル.txt", "a b/c d.txt"]: self.w(n, n)
        self.init(); self.w("日本語/ファイル.txt", "changed")
        self.assertEqual(self.check()[0]["modified"], ["日本語/ファイル.txt"])

    def test_paths_use_forward_slashes(self):
        self.w("a/b/c.txt", "1")
        self.assertIn("a/b/c.txt", self.init())


class TestExcludes(Base):
    def test_glob_excludes(self):
        self.w("a.txt", "1"); self.w("b.log", "2"); self.w("sub/c.log", "3")
        self.assertEqual(sorted(self.init(["*.log"])), ["a.txt"])

    def test_excluded_dir_not_descended(self):
        self.w("keep/a", "1"); self.w(".git/objects/x", "2"); self.w("node_modules/m/i.js", "3")
        self.assertEqual(sorted(self.init([".git", "node_modules"])), ["keep/a"])

    def test_changes_in_excluded_files_ignored(self):
        self.w("a", "1"); self.w("n.log", "1"); self.init(["*.log"]); self.w("n.log", "CHANGED")
        self.assertEqual(fim.summarize(self.check(["*.log"])[0]), 0)


class TestSymlinks(Base):
    def setUp(self):
        super().setUp()
        if not hasattr(os, "symlink"):
            self.skipTest("no symlink support")

    def test_symlink_recorded_not_followed(self):
        secret = os.path.join(self.tmp, "outside.txt"); open(secret, "w").write("SECRET")
        os.symlink(secret, os.path.join(self.root, "link"))
        files = self.init()
        self.assertEqual(files["link"]["type"], "symlink")
        self.assertNotEqual(files["link"]["sha256"], hashlib.sha256(b"SECRET").hexdigest())

    def test_editing_symlink_target_outside_is_not_a_change(self):
        secret = os.path.join(self.tmp, "outside.txt"); open(secret, "w").write("v1")
        os.symlink(secret, os.path.join(self.root, "link")); self.init()
        open(secret, "w").write("v2")
        self.assertEqual(fim.summarize(self.check()[0]), 0)

    def test_retargeted_symlink_is_modified(self):
        os.symlink("/etc/hosts", os.path.join(self.root, "link")); self.init()
        os.remove(os.path.join(self.root, "link")); os.symlink("/etc/passwd", os.path.join(self.root, "link"))
        self.assertEqual(self.check()[0]["modified"], ["link"])

    def test_symlink_loop_terminates(self):
        os.makedirs(os.path.join(self.root, "d"))
        os.symlink(self.root, os.path.join(self.root, "d", "loop"))
        t = time.time(); files = self.init()
        self.assertLess(time.time() - t, 5)
        self.assertEqual(files["d/loop"]["type"], "symlink")

    def test_dangling_symlink_ok(self):
        os.symlink("/no/such/target", os.path.join(self.root, "dead"))
        self.assertIn("dead", self.init())

    def test_file_replaced_by_symlink_detected(self):
        self.w("a", "real"); self.init()
        os.remove(os.path.join(self.root, "a")); os.symlink("/etc/hosts", os.path.join(self.root, "a"))
        self.assertEqual(self.check()[0]["modified"], ["a"])


class TestErrors(Base):
    def test_unreadable_file_reported_not_hidden(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores file permissions")
        p = self.w("secret", "x"); os.chmod(p, 0)
        try:
            files, errs = fim.scan(self.root)
            self.assertEqual([e["path"] for e in errs], ["secret"])
        finally:
            os.chmod(p, stat.S_IRWXU)

    def test_unreadable_simulated(self):
        self.w("a", "1"); self.w("b", "2")
        orig = fim.hash_file
        def boom(path, chunk=fim.CHUNK):
            if path.endswith("b"): raise PermissionError(13, "Permission denied")
            return orig(path, chunk)
        fim.hash_file = boom
        try:
            files, errs = fim.scan(self.root)
        finally:
            fim.hash_file = orig
        self.assertEqual((sorted(files), [e["path"] for e in errs]), (["a"], ["b"]))

    def test_not_a_directory(self):
        with self.assertRaises(fim.FimError): fim.scan(os.path.join(self.tmp, "nope"))

    def test_fifo_is_ignored_not_hung(self):
        if not hasattr(os, "mkfifo"): self.skipTest("no fifo")
        os.mkfifo(os.path.join(self.root, "pipe")); self.w("a", "1")
        t = time.time(); files = self.init()
        self.assertLess(time.time() - t, 5); self.assertEqual(sorted(files), ["a"])

    def test_empty_folder(self):
        self.assertEqual(self.init(), {}); self.assertEqual(fim.summarize(self.check()[0]), 0)

    def test_file_vanishing_during_scan_does_not_crash(self):
        self.w("a", "1"); self.w("b", "2")
        orig = fim.hash_file
        def vanish(path, chunk=fim.CHUNK):
            if path.endswith("b"): raise FileNotFoundError(2, "No such file or directory")
            return orig(path, chunk)
        fim.hash_file = vanish
        try:
            files, errs = fim.scan(self.root)
        finally:
            fim.hash_file = orig
        self.assertEqual(sorted(files), ["a"]); self.assertEqual(len(errs), 1)


class TestBaselineIntegrity(Base):
    def test_roundtrip(self):
        self.w("a", "1"); files = self.init()
        self.assertEqual(fim.load_baseline(self.base)["files"], files)

    def test_tampered_hash_detected(self):
        self.w("a", "1"); self.init()
        d = json.load(open(self.base)); d["files"]["a"]["sha256"] = "0" * 64
        json.dump(d, open(self.base, "w"))
        with self.assertRaisesRegex(fim.FimError, "checksum mismatch"): fim.load_baseline(self.base)

    def test_deleted_entry_in_baseline_detected(self):
        self.w("a", "1"); self.w("b", "2"); self.init()
        d = json.load(open(self.base)); del d["files"]["a"]; json.dump(d, open(self.base, "w"))
        with self.assertRaisesRegex(fim.FimError, "checksum mismatch"): fim.load_baseline(self.base)

    def test_corrupt_json(self):
        open(self.base, "w").write("{not json")
        with self.assertRaisesRegex(fim.FimError, "not valid JSON"): fim.load_baseline(self.base)

    def test_binary_garbage(self):
        open(self.base, "wb").write(bytes(range(256)))
        with self.assertRaises(fim.FimError): fim.load_baseline(self.base)

    def test_missing(self):
        with self.assertRaisesRegex(fim.FimError, "Run 'init'"): fim.load_baseline(self.base)

    def test_wrong_structures(self):
        for bad in ['[]', '{"files": 5}', '{"version":1,"files":{"a":5}}', '{"version":99,"files":{}}', '{"version":1,"files":{"a":{"sha256":1}}}']:
            open(self.base, "w").write(bad)
            with self.assertRaises(fim.FimError, msg=bad): fim.load_baseline(self.base)

    def test_atomic_write_leaves_no_temp_files(self):
        self.w("a", "1"); self.init()
        self.assertEqual([f for f in os.listdir(self.tmp) if f.endswith(".tmp")], [])

    def test_failed_write_keeps_old_baseline(self):
        self.w("a", "1"); self.init(); before = open(self.base).read()
        orig = fim.json.dump
        fim.json.dump = lambda *a, **k: (_ for _ in ()).throw(OSError("disk full"))
        try:
            with self.assertRaises(OSError): fim.save_baseline(self.base, self.root, {}, [])
        finally:
            fim.json.dump = orig
        self.assertEqual(open(self.base).read(), before)
        self.assertEqual([f for f in os.listdir(self.tmp) if f.endswith(".tmp")], [])


class TestCLI(Base):
    def test_full_flow_and_exit_codes(self):
        self.w("a", "1")
        self.assertEqual(self.cli("init", self.root, "-b", self.base)[0], 0)
        self.assertEqual(self.cli("check", self.root, "-b", self.base)[0], 0)
        self.w("a", "2")
        code, out, _ = self.cli("check", self.root, "-b", self.base)
        self.assertEqual(code, 1); self.assertIn("MODIFIED  a", out)

    def test_json_output(self):
        self.w("a", "1"); self.cli("init", self.root, "-b", self.base); self.w("b", "2")
        code, out, _ = self.cli("check", self.root, "-b", self.base, "--json")
        d = json.loads(out); self.assertEqual((code, d["added"], d["changes"]), (1, ["b"], 1))

    def test_check_without_baseline_exit_2(self):
        code, _, err = self.cli("check", self.root, "-b", self.base)
        self.assertEqual(code, 2); self.assertIn("Run 'init'", err)

    def test_tampered_baseline_exit_2(self):
        self.w("a", "1"); self.cli("init", self.root, "-b", self.base)
        d = json.load(open(self.base)); d["files"]["a"]["sha256"] = "f" * 64; json.dump(d, open(self.base, "w"))
        code, _, err = self.cli("check", self.root, "-b", self.base)
        self.assertEqual(code, 2); self.assertIn("modified", err)

    def test_baseline_inside_folder_not_scanned(self):
        self.w("a", "1"); inside = os.path.join(self.root, "fim-baseline.json")
        self.cli("init", self.root, "-b", inside)
        self.assertEqual(self.cli("check", self.root, "-b", inside)[0], 0)
        self.assertNotIn("fim-baseline.json", json.load(open(inside))["files"])

    def test_bad_folder_exit_2(self):
        self.assertEqual(self.cli("init", os.path.join(self.tmp, "nope"), "-b", self.base)[0], 2)

    def test_check_remembers_init_excludes(self):
        self.w("a", "1"); self.w("n.log", "1")
        self.cli("init", self.root, "-b", self.base, "-x", "*.log"); self.w("n.log", "CHANGED")
        self.assertEqual(self.cli("check", self.root, "-b", self.base)[0], 0)

    def test_deleted_reported(self):
        self.w("a", "1"); self.w("b", "2"); self.cli("init", self.root, "-b", self.base)
        os.remove(os.path.join(self.root, "a"))
        code, out, _ = self.cli("check", self.root, "-b", self.base)
        self.assertEqual(code, 1); self.assertIn("DELETED   a", out)

    def test_performance_2000_files(self):
        for i in range(2000): self.w(f"d{i % 20}/f{i}.txt", str(i))
        t = time.time(); self.cli("init", self.root, "-b", self.base); self.cli("check", self.root, "-b", self.base)
        self.assertLess(time.time() - t, 15)


if __name__ == "__main__":
    unittest.main()
