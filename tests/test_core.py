import os
import tempfile
import unittest

from hisn.core import (
    FAIL,
    OK,
    UNKNOWN,
    WARN,
    Ctx,
    check_aslr,
    check_empty_password_hashes,
    check_ip_forward,
    check_listeners,
    check_pending_updates,
    check_shadow_permissions,
    check_ssh_empty_passwords,
    check_ssh_password_auth,
    check_ssh_root_login,
    check_uid_zero,
    run_all,
    summarize,
)


def make_root(files):
    root = tempfile.mkdtemp(prefix="hisn-test-")
    for relative, content in files.items():
        path = os.path.join(root, relative.lstrip("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
    return root


def stub_runner(code, out="", err=""):
    def runner(_argv):
        return code, out, err

    return runner


class SSHTests(unittest.TestCase):
    def test_password_auth_yes_is_fail(self):
        root = make_root({"/etc/ssh/sshd_config": "PasswordAuthentication yes\n"})
        self.assertEqual(check_ssh_password_auth(Ctx(root)).state, FAIL)

    def test_password_auth_no_is_ok(self):
        root = make_root({"/etc/ssh/sshd_config": "passwordauthentication no\n"})
        self.assertEqual(check_ssh_password_auth(Ctx(root)).state, OK)

    def test_last_value_wins(self):
        text = "PasswordAuthentication yes\nPasswordAuthentication no\n"
        root = make_root({"/etc/ssh/sshd_config": text})
        self.assertEqual(check_ssh_password_auth(Ctx(root)).state, OK)

    def test_missing_config_is_unknown_with_reason(self):
        root = make_root({})
        finding = check_ssh_password_auth(Ctx(root))
        self.assertEqual(finding.state, UNKNOWN)
        self.assertTrue(finding.reason.strip())

    def test_root_login_yes_is_fail(self):
        root = make_root({"/etc/ssh/sshd_config": "PermitRootLogin yes\n"})
        self.assertEqual(check_ssh_root_login(Ctx(root)).state, FAIL)

    def test_root_login_prohibit_password_is_ok(self):
        root = make_root({"/etc/ssh/sshd_config": "PermitRootLogin prohibit-password\n"})
        self.assertEqual(check_ssh_root_login(Ctx(root)).state, OK)

    def test_empty_passwords(self):
        root = make_root({"/etc/ssh/sshd_config": "PermitEmptyPasswords yes\n"})
        self.assertEqual(check_ssh_empty_passwords(Ctx(root)).state, FAIL)


class AccountTests(unittest.TestCase):
    def test_extra_uid_zero_is_fail(self):
        passwd = "root:x:0:0:root:/root:/bin/bash\nbackup:x:0:0::/:/bin/sh\n"
        root = make_root({"/etc/passwd": passwd})
        finding = check_uid_zero(Ctx(root))
        self.assertEqual(finding.state, FAIL)
        self.assertIn("backup", finding.reason)

    def test_single_root_is_ok(self):
        root = make_root({"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n"})
        self.assertEqual(check_uid_zero(Ctx(root)).state, OK)

    def test_empty_hash_is_fail(self):
        shadow = "root:$6$abc:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n"
        root = make_root({"/etc/shadow": shadow})
        self.assertEqual(check_empty_password_hashes(Ctx(root)).state, FAIL)

    def test_shadow_not_readable_is_unknown(self):
        root = make_root({})
        self.assertEqual(check_empty_password_hashes(Ctx(root)).state, UNKNOWN)

    def test_shadow_world_readable_is_fail(self):
        root = make_root({"/etc/shadow": "root:$6$x:1:0:99999:7:::\n"})
        os.chmod(os.path.join(root, "etc/shadow"), 0o644)
        self.assertEqual(check_shadow_permissions(Ctx(root)).state, FAIL)

    def test_shadow_640_is_ok(self):
        root = make_root({"/etc/shadow": "root:$6$x:1:0:99999:7:::\n"})
        os.chmod(os.path.join(root, "etc/shadow"), 0o640)
        self.assertEqual(check_shadow_permissions(Ctx(root)).state, OK)

    def test_shadow_600_is_ok(self):
        root = make_root({"/etc/shadow": "root:$6$x:1:0:99999:7:::\n"})
        os.chmod(os.path.join(root, "etc/shadow"), 0o600)
        self.assertEqual(check_shadow_permissions(Ctx(root)).state, OK)

    def test_shadow_group_writable_is_warn(self):
        root = make_root({"/etc/shadow": "root:$6$x:1:0:99999:7:::\n"})
        os.chmod(os.path.join(root, "etc/shadow"), 0o660)
        self.assertEqual(check_shadow_permissions(Ctx(root)).state, WARN)


TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
ANY_LISTENER = TCP_HEADER + "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1\n"
LOOP_LISTENER = TCP_HEADER + "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1\n"


class NetworkTests(unittest.TestCase):
    def test_listener_on_all_interfaces_is_warn(self):
        root = make_root({"/proc/net/tcp": ANY_LISTENER})
        finding = check_listeners(Ctx(root))
        self.assertEqual(finding.state, WARN)
        self.assertIn("22", finding.reason)

    def test_loopback_only_is_ok(self):
        root = make_root({"/proc/net/tcp": LOOP_LISTENER})
        self.assertEqual(check_listeners(Ctx(root)).state, OK)

    def test_no_proc_is_unknown(self):
        root = make_root({})
        self.assertEqual(check_listeners(Ctx(root)).state, UNKNOWN)


class KernelTests(unittest.TestCase):
    def test_aslr_full_is_ok(self):
        root = make_root({"/proc/sys/kernel/randomize_va_space": "2\n"})
        self.assertEqual(check_aslr(Ctx(root)).state, OK)

    def test_aslr_off_is_fail(self):
        root = make_root({"/proc/sys/kernel/randomize_va_space": "0\n"})
        self.assertEqual(check_aslr(Ctx(root)).state, FAIL)

    def test_aslr_partial_is_warn(self):
        root = make_root({"/proc/sys/kernel/randomize_va_space": "1\n"})
        self.assertEqual(check_aslr(Ctx(root)).state, WARN)

    def test_ip_forward_on_is_warn(self):
        root = make_root({"/proc/sys/net/ipv4/ip_forward": "1\n"})
        self.assertEqual(check_ip_forward(Ctx(root)).state, WARN)


class UpdateTests(unittest.TestCase):
    def test_pending_updates_are_counted(self):
        root = make_root({"/var/lib/dpkg/status": "Package: x\n"})
        out = "Inst base-files [12] (13 Debian:stable [amd64])\nInst curl [8.0] (8.1 Debian:stable [amd64])\n"
        finding = check_pending_updates(Ctx(root, stub_runner(0, out)))
        self.assertEqual(finding.state, WARN)
        self.assertIn("2", finding.reason)

    def test_clean_system_is_ok(self):
        root = make_root({"/var/lib/dpkg/status": "Package: x\n"})
        self.assertEqual(check_pending_updates(Ctx(root, stub_runner(0, ""))).state, OK)

    def test_runner_failure_is_unknown(self):
        root = make_root({"/var/lib/dpkg/status": "Package: x\n"})
        finding = check_pending_updates(Ctx(root, stub_runner(1, "", "apt not found")))
        self.assertEqual(finding.state, UNKNOWN)
        self.assertTrue(finding.reason.strip())


class ReadLimitTests(unittest.TestCase):
    def test_read_is_capped(self):
        root = make_root({"/etc/passwd": "x" * (2 * 1024 * 1024)})
        self.assertEqual(len(Ctx(root).read("/etc/passwd")), Ctx.MAX_READ)


class HonestyTests(unittest.TestCase):
    def test_every_non_ok_finding_has_a_reason(self):
        root = make_root({})
        findings = run_all(Ctx(root, stub_runner(127, "", "no apt")))
        self.assertTrue(findings)
        for finding in findings:
            self.assertIn(finding.state, {OK, WARN, FAIL, UNKNOWN})
            if finding.state != OK:
                self.assertTrue(finding.reason.strip(), f"{finding.id} من غير سبب")

    def test_summary_counts_every_finding(self):
        root = make_root({})
        findings = run_all(Ctx(root, stub_runner(127, "", "no apt")))
        counts = summarize(findings)
        self.assertEqual(sum(counts.values()), len(findings))

    def test_real_system_run_does_not_crash(self):
        findings = run_all(Ctx())
        self.assertGreaterEqual(len(findings), 10)


if __name__ == "__main__":
    unittest.main()
