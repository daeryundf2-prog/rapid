from rapidtriage.artifacts.linux import LinuxSystemArtifactsProvider
from tests.test_export_row_readers import TemporaryRoot


class LinuxLogTests(TemporaryRoot):
    def rows(self, kind):
        return [r.details for r in LinuxSystemArtifactsProvider().collect(self.root) if r.artifact_type == kind]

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
