from rapidtriage.artifacts.linux import LinuxSystemArtifactsProvider
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.core.artifacts import run_artifact_collection
from tests.test_export_row_readers import TemporaryRoot


class LinuxLogTests(TemporaryRoot):
    def rows(self, kind):
        return [r.details for r in LinuxSystemArtifactsProvider().collect(self.root) if r.artifact_type == kind]

    def test_home_account(self):
        self.write("home/old/.bash_history", "#1700000010\nid")
        passwd = self.write("etc/passwd", "u:x:1001:1001::/home/old:/bin/bash\n")
        (row,) = self.rows("linux-shell-history")
        self.assertEqual(row["user"], "u")
        self.assertIn("/home/old/", row["source_path"])
        passwd.write_text(passwd.read_text() + "v:x:1002:1002::/home/old:/bin/sh\n")
        (row,) = self.rows("linux-shell-history")
        self.assertEqual(row["user"], "")
        self.assertEqual(row["user_candidates"], ["u", "v"])

    def test_macos_history_has_one_reader_and_preserves_repeated_lines(self):
        self.write("System/Library/.keep", "")
        self.write("etc/passwd", "u:x:501:20::/Users/u:/bin/sh")
        self.write("Users/u/.bash_history", "#1700000000\n/tmp/monthly\n/tmp/monthly")
        rows = [*LinuxSystemArtifactsProvider().collect(self.root), *MacOsSystemArtifactsProvider().collect(self.root)]
        self.assertEqual(
            [(r.artifact_type, r.details["source_offset"]) for r in rows if r.artifact_type.endswith("-shell-history")],
            [("macos-shell-history", 2), ("macos-shell-history", 3)],
        )
        standalone = run_artifact_collection(self.root, kind="linux-system", use_cache=False)
        self.assertFalse(standalone["parser_errors"])
        self.assertEqual(standalone["summary"]["artifact_type_counts"]["linux-shell-history"], 2)

    def test_root_history_through_volume_links(self):
        self.write("System/Library/.keep", "")
        self.write("private/etc/passwd", "root:*:0:0::/var/root:/bin/sh")
        self.write("private/var/root/.zsh_history", ": 1700000000:1;/tmp/monthly")
        for name in ("etc", "var"):
            (self.root / name).symlink_to("private/" + name, target_is_directory=True)
        self.assertEqual(self.rows("linux-shell-history"), [])
        (row,) = [r for r in MacOsSystemArtifactsProvider().collect(self.root) if r.artifact_type == "macos-shell-history"]
        self.assertEqual(row.details["timestamp"], "2023-11-14T22:13:20+00:00")

    def test_history_format(self):
        self.write("home/old/.bash_history", "#1700000000\n: 60; echo ready")
        self.write("home/old/.zsh_history", ": 1700000000:60;echo ready")
        rows = self.rows("linux-shell-history")
        self.assertCountEqual([r["command"] for r in rows], [": 60; echo ready", "echo ready"])
        self.assertEqual({r["timestamp"] for r in rows}, {"2023-11-14T22:13:20+00:00"})

    def test_library_alone_does_not_claim_system_cron(self):
        self.write("Library/notes.txt", "memo")
        self.write("etc/passwd", "u:x:501:20::/home/u:/bin/sh")
        self.write("etc/crontab", "@daily u /home/u/report")
        (row,) = self.rows("linux-cron-entry")
        self.assertEqual((row["user"], row["risk_score"]), ("u", 35))
        self.assertFalse(any(r.artifact_type == "macos-cron-entry" for r in MacOsSystemArtifactsProvider().collect(self.root)))

    def test_cron_zones(self):
        self.write(
            "etc/cron.d/archive",
            'CRON_TZ=Asia/Seoul\n0 8 * * * u /bin/date\nCRON_TZ = "UTC"\n@daily u id',
        )
        self.write("etc/cron.d/other", "@weekly u id")
        self.assertEqual(
            {r["schedule"]: r.get("cron_tz") for r in self.rows("linux-cron-entry")},
            {"0 8 * * *": "Asia/Seoul", "@daily": "UTC", "@weekly": None},
        )

    def test_at_job_records_only_a_unique_uid_owner(self):
        job = "a0000101c3b2a1"
        self.write("var/spool/cron/atjobs/" + job, "# atrun uid=0 gid=0\n# mail root 0\n/tmp/report")
        root = "root:x:0:0::/root:/bin/sh\n"
        other = "ops:x:0:0::/home/ops:/bin/sh\n"
        for entries in (root + other, other + root):
            self.write("etc/passwd", entries)
            (row,) = self.rows("linux-cron-entry")
            self.assertEqual((row["uid"], row["gid"], row["owner"], row["user"]), ("0", "0", job, ""))
            self.assertEqual(row["user_candidates"], ["ops", "root"])
            self.assertIn("user-writable-exec-path", row["risk_flags"])
        self.write("etc/passwd", root + root)
        (row,) = self.rows("linux-cron-entry")
        self.assertEqual((row["owner"], row["user"]), (job, "root"))

    def test_sparse_year_boundaries_keep_calendar_order(self):
        login = " h sshd[9]: Accepted publickey for u from 192.0.2.4 port 4567 ssh2"
        for stamps, offsets in (
            (["Jan  1 13:00:00", "Dec 31 14:00:00", "Jan  1 15:00:00"], [1, 1, 0]),
            (["Jan 01 12:00:00", "Dec 31 12:00:00"], [0, 0]),
            (["Jan 01 00:00:02", "Dec 31 23:59:59"], [-1, 0]),
        ):
            self.write("var/log/auth.log", "\n".join(stamp + login for stamp in stamps))
            rows = self.rows("linux-auth-log-event")
            self.assertEqual([row["years_before_last_line"] for row in rows], offsets)
            self.assertEqual({row["timestamp"] for row in rows}, {""})
            self.assertEqual({row["relative_year_basis"] for row in rows}, {"estimated-from-log-order"})

    def test_rpm_events(self):
        self.write(
            "var/log/yum.log",
            "Dec 31 23:59:00 Installed: 1:nmap-ncat-6.40-19.el7.x86_64\n"
            "Dec 31 23:59:01 Dep-Installed: libfoo-1.0-1.el7.x86_64\n"
            "Jan 01 00:01:00 Erased: python-requests-oauthlib\n"
            "Jan 01 00:02:00 Installed: 1:389-ds-base-1.3-1.el7.x86_64",
        )
        self.assertEqual(
            [(r["action"], r["package"], r["version"]) for r in self.rows("linux-package-event")],
            [
                ("install", "nmap-ncat", "1:6.40-19.el7"),
                ("install", "libfoo", "1.0-1.el7"),
                ("remove", "python-requests-oauthlib", ""),
                ("install", "389-ds-base", "1:1.3-1.el7"),
            ],
        )

    def test_home_shared_with_service_account(self):
        self.write("root/.bash_history", "id")
        self.write(
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\noperator:x:11:0:operator:/root:/sbin/nologin\n",
        )
        (row,) = self.rows("linux-shell-history")
        self.assertEqual(row["user"], "root")
        self.assertNotIn("user_candidates", row)

    def test_zsh_lines_in_a_bash_file(self):
        self.write("home/u/.bash_history", "ls\n: 1700000000:0;whoami")
        self.assertCountEqual(
            [(r["command"], r["timestamp"]) for r in self.rows("linux-shell-history")],
            [("ls", ""), ("whoami", "2023-11-14T22:13:20+00:00")],
        )

    def test_rpm_names_without_version(self):
        self.write(
            "var/log/yum.log",
            "Jan 01 00:01:00 Erased: 1:nmap-ncat\n"
            "Jan 01 00:01:01 Obsoleted: python-requests-oauthlib\n"
            "Jan 01 00:01:02 Erased: gpg-pubkey-fd431d51-4ae0493b",
        )
        self.assertEqual(
            [(r["package"], r["version"]) for r in self.rows("linux-package-event")],
            [("nmap-ncat", ""), ("python-requests-oauthlib", ""), ("gpg-pubkey", "fd431d51-4ae0493b")],
        )
