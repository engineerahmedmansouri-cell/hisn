"""حِصن — نواة الفحص.

قاعدة واحدة بتحكم الملف ده: أي فحص مش قادر يقيس حاجة بيرجّع UNKNOWN وسبب مكتوب.
مفيش فحص بيرجّع ok وهو مش متأكد.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from dataclasses import dataclass, field

from . import nvd

OK = "ok"
WARN = "warn"
FAIL = "fail"
UNKNOWN = "unknown"

STATE_AR = {
    OK: "سليم",
    WARN: "تحذير",
    FAIL: "خطر",
    UNKNOWN: "مش مقاس",
}


@dataclass
class Finding:
    id: str
    title: str
    category: str
    state: str
    reason: str
    why: str = ""
    fix: str = ""
    verify: str = ""
    evidence: str = ""

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "state": self.state,
            "state_ar": STATE_AR.get(self.state, self.state),
            "reason": self.reason,
            "why": self.why,
            "fix": self.fix,
            "verify": self.verify,
            "evidence": self.evidence,
        }


class Ctx:
    """جذر الملفات وأداة تنفيذ الأوامر، عشان الاختبارات تشتغل على شجرة وهمية."""

    def __init__(self, root: str = "/", runner=None, nvd_fetcher=None, nvd_cache: str = None,
                 nvd_enabled: bool = True, nvd_max_queries: int = 4):
        self.root = root.rstrip("/") or ""
        self._runner = runner or self._default_runner
        self.nvd_fetcher = nvd_fetcher
        self.nvd_cache = nvd_cache or nvd.DEFAULT_CACHE
        self.nvd_enabled = nvd_enabled
        self.nvd_max_queries = nvd_max_queries

    def path(self, relative: str) -> str:
        return os.path.join(self.root, relative.lstrip("/")) if self.root else relative

    MAX_READ = 1024 * 1024  # ملف إعداد مش أكبر من ميجا، والحجم ده حد أمان

    def read(self, relative: str):
        try:
            with open(self.path(relative), "r", encoding="utf-8", errors="replace") as handle:
                return handle.read(self.MAX_READ)
        except FileNotFoundError:
            return None
        except OSError:
            return None

    def exists(self, relative: str) -> bool:
        return os.path.exists(self.path(relative))

    def mode(self, relative: str):
        try:
            return stat.S_IMODE(os.stat(self.path(relative)).st_mode)
        except OSError:
            return None

    def run(self, argv):
        return self._runner(argv)

    @staticmethod
    def _default_runner(argv):
        try:
            done = subprocess.run(
                argv, capture_output=True, text=True, timeout=20, check=False
            )
            return done.returncode, done.stdout, done.stderr
        except (OSError, subprocess.SubprocessError) as exc:
            return 127, "", str(exc)


# ---------------------------------------------------------------- sshd


def _sshd_value(text: str, key: str):
    """آخر قيمة مذكورة للمفتاح، بغض النظر عن حالة الحروف أو شكل السطر."""
    found = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"\s*=\s*", " ", line, count=1)
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == key.lower():
            found = parts[1].strip().strip('"')
    return found


def _sshd_config(ctx: Ctx):
    for candidate in ("/etc/ssh/sshd_config",):
        text = ctx.read(candidate)
        if text is not None:
            return candidate, text
    return None, None


def check_ssh_password_auth(ctx: Ctx) -> Finding:
    path, text = _sshd_config(ctx)
    if text is None:
        return Finding(
            "ssh.password_auth", "تسجيل الدخول بكلمة سر في SSH", "SSH", UNKNOWN,
            "ملف sshd_config مش موجود، فمفيش إعداد نقدر نقيسه.",
            why="لو SSH مش متثبت، مفيش خطر من الباب ده، بس مفيش إعداد مقاس كمان.",
            fix="لو SSH مش محتاجه: احذفه أو عطّله. لو محتاجه: ثبّته واضبط الإعداد.",
            verify="systemctl status ssh",
        )
    value = _sshd_value(text, "PasswordAuthentication")
    if value is None:
        return Finding(
            "ssh.password_auth", "تسجيل الدخول بكلمة سر في SSH", "SSH", WARN,
            "الإعداد مش مذكور صريح، والقيمة الافتراضية في OpenSSH هي yes.",
            why="كلمة السر وحدها أضعف من مفتاح، وبتفتح الباب للتخمين والقوائم المسربة.",
            fix="أضف السطر ده في /etc/ssh/sshd_config:\nPasswordAuthentication no\nوبعدها: systemctl reload ssh",
            verify="sshd -T | grep -i passwordauthentication",
            evidence=path,
        )
    if value.lower() == "yes":
        return Finding(
            "ssh.password_auth", "تسجيل الدخول بكلمة سر في SSH", "SSH", FAIL,
            "PasswordAuthentication مضبوطة على yes.",
            why="أي كلمة سر ضعيفة أو مسربة بتبقى مفتاح دخول للسيرفر، والهجوم على SSH بيبدأ من هنا.",
            fix="في /etc/ssh/sshd_config:\nPasswordAuthentication no\nPubkeyAuthentication yes\nوبعدها: systemctl reload ssh",
            verify="sshd -T | grep -i passwordauthentication",
            evidence=f"{path}: PasswordAuthentication {value}",
        )
    return Finding(
        "ssh.password_auth", "تسجيل الدخول بكلمة سر في SSH", "SSH", OK,
        f"PasswordAuthentication مضبوطة على {value}.",
        fix="مفيش حاجة مطلوبة.",
        verify="sshd -T | grep -i passwordauthentication",
    )


def check_ssh_root_login(ctx: Ctx) -> Finding:
    path, text = _sshd_config(ctx)
    if text is None:
        return Finding(
            "ssh.root_login", "دخول root عن طريق SSH", "SSH", UNKNOWN,
            "ملف sshd_config مش موجود، فمفيش إعداد نقدر نقيسه.",
            fix="لو SSH مش متثبت، مفيش حاجة مطلوبة.",
            verify="systemctl status ssh",
        )
    value = _sshd_value(text, "PermitRootLogin")
    if value is None:
        return Finding(
            "ssh.root_login", "دخول root عن طريق SSH", "SSH", WARN,
            "الإعداد مش مذكور، والقيمة الافتراضية prohibit-password.",
            why="دخول root المباشر بيلغي طبقة: أي خطأ في الصلاحيات بيبقى خطأ بصلاحيات كاملة.",
            fix="في /etc/ssh/sshd_config:\nPermitRootLogin no",
            verify="sshd -T | grep -i permitrootlogin",
            evidence=path,
        )
    lowered = value.lower()
    if lowered == "yes":
        return Finding(
            "ssh.root_login", "دخول root عن طريق SSH", "SSH", FAIL,
            "PermitRootLogin مضبوطة على yes.",
            why="root مباشرة من الشبكة بيسيب أثر أقل في اللوج، وبيخلي أي كلمة سر مسربة كارثة كاملة.",
            fix="في /etc/ssh/sshd_config:\nPermitRootLogin no\nوبعدها: systemctl reload ssh",
            verify="sshd -T | grep -i permitrootlogin",
            evidence=f"{path}: PermitRootLogin {value}",
        )
    if lowered in ("prohibit-password", "without-password", "forced-commands-only"):
        return Finding(
            "ssh.root_login", "دخول root عن طريق SSH", "SSH", OK,
            f"PermitRootLogin مضبوطة على {value}، يعني مفيش دخول بكلمة سر لـ root.",
            fix="مفيش حاجة مطلوبة.",
            verify="sshd -T | grep -i permitrootlogin",
        )
    return Finding(
        "ssh.root_login", "دخول root عن طريق SSH", "SSH", OK,
        f"PermitRootLogin مضبوطة على {value}.",
        fix="مفيش حاجة مطلوبة.",
        verify="sshd -T | grep -i permitrootlogin",
    )


def check_ssh_empty_passwords(ctx: Ctx) -> Finding:
    path, text = _sshd_config(ctx)
    if text is None:
        return Finding(
            "ssh.empty_passwords", "كلمات سر فاضية في SSH", "SSH", UNKNOWN,
            "ملف sshd_config مش موجود.",
            fix="لو SSH مش متثبت، مفيش حاجة مطلوبة.",
            verify="systemctl status ssh",
        )
    value = _sshd_value(text, "PermitEmptyPasswords")
    if value is not None and value.lower() == "yes":
        return Finding(
            "ssh.empty_passwords", "كلمات سر فاضية في SSH", "SSH", FAIL,
            "PermitEmptyPasswords مضبوطة على yes.",
            why="حساب بكلمة سر فاضية معناه دخول من غير أي تحقق.",
            fix="في /etc/ssh/sshd_config:\nPermitEmptyPasswords no",
            verify="sshd -T | grep -i permitemptypasswords",
            evidence=f"{path}: PermitEmptyPasswords {value}",
        )
    return Finding(
        "ssh.empty_passwords", "كلمات سر فاضية في SSH", "SSH", OK,
        "PermitEmptyPasswords مش مفعّلة.",
        fix="مفيش حاجة مطلوبة.",
        verify="sshd -T | grep -i permitemptypasswords",
    )


# ------------------------------------------------------------ accounts


def check_uid_zero(ctx: Ctx) -> Finding:
    text = ctx.read("/etc/passwd")
    if text is None:
        return Finding(
            "accounts.uid0", "حسابات بصلاحيات root", "الحسابات", UNKNOWN,
            "ملف /etc/passwd مش موجود أو مش مقروء.",
            fix="اتأكد إنك بتشغّل الأداة على نظام لينكس سليم.",
            verify="head -1 /etc/passwd",
        )
    extra = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 4 and fields[2] == "0" and fields[0] != "root":
            extra.append(fields[0])
    if extra:
        return Finding(
            "accounts.uid0", "حسابات بصلاحيات root", "الحسابات", FAIL,
            "فيه حسابات تانية بـ UID 0: " + ", ".join(extra),
            why="UID 0 معناه صلاحيات كاملة، وأي حساب زيادة بيه بيلغي فكرة إن root واحد معروف.",
            fix="راجع كل حساب منهم. لو مش محتاج: userdel <name>. لو محتاج: غيّر الـ UID لرقم عادي.",
            verify="awk -F: '$3==0 {print $1}' /etc/passwd",
            evidence=", ".join(extra),
        )
    return Finding(
        "accounts.uid0", "حسابات بصلاحيات root", "الحسابات", OK,
        "مفيش غير root بـ UID 0.",
        fix="مفيش حاجة مطلوبة.",
        verify="awk -F: '$3==0 {print $1}' /etc/passwd",
    )


def check_empty_password_hashes(ctx: Ctx) -> Finding:
    text = ctx.read("/etc/shadow")
    if text is None:
        return Finding(
            "accounts.empty_hash", "حسابات بكلمة سر فاضية", "الحسابات", UNKNOWN,
            "/etc/shadow مش مقروء (غالباً محتاج root).",
            why="الحساب اللي من غير هاش معناه دخول من غير كلمة سر.",
            fix="شغّل الأداة بصلاحيات root عشان تقيس الملف ده.",
            verify="sudo awk -F: '$2==\"\" {print $1}' /etc/shadow",
        )
    empty = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 2 and fields[1] == "":
            empty.append(fields[0])
    if empty:
        return Finding(
            "accounts.empty_hash", "حسابات بكلمة سر فاضية", "الحسابات", FAIL,
            "حسابات من غير كلمة سر: " + ", ".join(empty),
            why="أي حساب بهاش فاضي بيدخل من غير تحقق، وده باب خلفي دائم.",
            fix="لكل حساب منهم: passwd -l <name> لو مش مستخدم، أو passwd <name> لكلمة سر.",
            verify="sudo awk -F: '$2==\"\" {print $1}' /etc/shadow",
            evidence=", ".join(empty),
        )
    return Finding(
        "accounts.empty_hash", "حسابات بكلمة سر فاضية", "الحسابات", OK,
        "كل الحسابات ليها هاش كلمة سر.",
        fix="مفيش حاجة مطلوبة.",
        verify="sudo awk -F: '$2==\"\" {print $1}' /etc/shadow",
    )


def check_shadow_permissions(ctx: Ctx) -> Finding:
    mode = ctx.mode("/etc/shadow")
    if mode is None:
        return Finding(
            "files.shadow_perms", "صلاحيات /etc/shadow", "صلاحيات الملفات", UNKNOWN,
            "مش قادرين نقرا صلاحيات /etc/shadow.",
            fix="شغّل الأداة بصلاحيات root.",
            verify="stat -c '%a %U:%G' /etc/shadow",
        )
    if mode & 0o007:
        return Finding(
            "files.shadow_perms", "صلاحيات /etc/shadow", "صلاحيات الملفات", FAIL,
            f"الصلاحيات {oct(mode)[2:]}، وأي مستخدم على الجهاز يقدر يقرا الهاشات.",
            why="هاش كلمة السر اللي بيتسرب بيبدأ منه كسر بالقاموس على أي جهاز تاني.",
            fix="chmod 640 /etc/shadow\nchown root:shadow /etc/shadow",
            verify="stat -c '%a %U:%G' /etc/shadow",
            evidence=f"mode={oct(mode)[2:]}",
        )
    if mode & 0o030:
        return Finding(
            "files.shadow_perms", "صلاحيات /etc/shadow", "صلاحيات الملفات", WARN,
            f"الصلاحيات {oct(mode)[2:]}، والمجموعة تقدر تكتب أو تنفّذ الملف.",
            why="الكتابة على ملف الهاشات معناها إن حد يقدر يحط هاش بكلمة سر يعرفها.",
            fix="chmod 640 /etc/shadow\nchown root:shadow /etc/shadow",
            verify="stat -c '%a %U:%G' /etc/shadow",
            evidence=f"mode={oct(mode)[2:]}",
        )
    return Finding(
        "files.shadow_perms", "صلاحيات /etc/shadow", "صلاحيات الملفات", OK,
        f"الصلاحيات {oct(mode)[2:]}، ومفيش وصول لغير المالك.",
        fix="مفيش حاجة مطلوبة.",
        verify="stat -c '%a %U:%G' /etc/shadow",
    )


# -------------------------------------------------------------- network


def _listeners(ctx: Ctx):
    rows = []
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        text = ctx.read(name)
        if text is None:
            continue
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local, state = parts[1], parts[3]
            if state != "0A":
                continue
            address, _, port_hex = local.partition(":")
            try:
                port = int(port_hex, 16)
            except ValueError:
                continue
            rows.append((name, address, port))
    return rows


def check_listeners(ctx: Ctx) -> Finding:
    rows = _listeners(ctx)
    if not rows:
        if ctx.read("/proc/net/tcp") is None:
            return Finding(
                "net.listeners", "المنافذ اللي بتسمع", "الشبكة", UNKNOWN,
                "/proc/net/tcp مش موجود، فمفيش قياس.",
                fix="اتأكد إنك على لينكس.",
                verify="ss -lnt",
            )
        return Finding(
            "net.listeners", "المنافذ اللي بتسمع", "الشبكة", OK,
            "مفيش أي منفذ في حالة استماع.",
            fix="مفيش حاجة مطلوبة.",
            verify="ss -lnt",
        )
    exposed = []
    for name, address, port in rows:
        if address.upper() in ("0100007F", "00000000000000000000000001000000"):
            continue
        exposed.append(port)
    exposed = sorted(set(exposed))
    if not exposed:
        return Finding(
            "net.listeners", "المنافذ اللي بتسمع", "الشبكة", OK,
            "كل المنافذ اللي بتسمع على loopback بس.",
            fix="مفيش حاجة مطلوبة.",
            verify="ss -lnt",
        )
    return Finding(
        "net.listeners", "المنافذ اللي بتسمع", "الشبكة", WARN,
        f"{len(exposed)} منفذ بيسمع على كل الواجهات: " + ", ".join(str(p) for p in exposed),
        why="كل منفذ مفتوح على 0.0.0.0 هو خدمة بترد على الإنترنت لو الجدار الناري سامح.",
        fix="اقفل اللي مش محتاجه، واربط الباقي بالعنوان الصح في الإعداد، وبعدها:\nss -lnt",
        verify="ss -lnt",
        evidence=", ".join(str(p) for p in exposed),
    )


# --------------------------------------------------------------- kernel


def _sysctl(ctx: Ctx, relative: str):
    text = ctx.read(relative)
    if text is None:
        return None
    return text.strip()


def check_aslr(ctx: Ctx) -> Finding:
    value = _sysctl(ctx, "/proc/sys/kernel/randomize_va_space")
    if value is None:
        return Finding(
            "kernel.aslr", "عشوائية عناوين الذاكرة (ASLR)", "النواة", UNKNOWN,
            "/proc/sys/kernel/randomize_va_space مش مقروء.",
            fix="اتأكد إنك على لينكس.",
            verify="sysctl kernel.randomize_va_space",
        )
    if value == "2":
        return Finding(
            "kernel.aslr", "عشوائية عناوين الذاكرة (ASLR)", "النواة", OK,
            "القيمة 2، يعني عشوائية كاملة.",
            fix="مفيش حاجة مطلوبة.",
            verify="sysctl kernel.randomize_va_space",
        )
    state = FAIL if value == "0" else WARN
    return Finding(
        "kernel.aslr", "عشوائية عناوين الذاكرة (ASLR)", "النواة", state,
        f"القيمة {value}، والقيمة المطلوبة 2.",
        why="من غير عشوائية كاملة، استغلال ثغرة في برنامج بيبقى أسهل بكتير لأن العناوين ثابتة.",
        fix="sysctl -w kernel.randomize_va_space=2\nوللدوام: أضف kernel.randomize_va_space=2 في /etc/sysctl.d/99-hisn.conf",
        verify="sysctl kernel.randomize_va_space",
        evidence=f"randomize_va_space={value}",
    )


def check_syncookies(ctx: Ctx) -> Finding:
    value = _sysctl(ctx, "/proc/sys/net/ipv4/tcp_syncookies")
    if value is None:
        return Finding(
            "kernel.syncookies", "حماية من إغراق اتصالات TCP", "النواة", UNKNOWN,
            "/proc/sys/net/ipv4/tcp_syncookies مش مقروء.",
            fix="اتأكد إنك على لينكس.",
            verify="sysctl net.ipv4.tcp_syncookies",
        )
    if value == "1":
        return Finding(
            "kernel.syncookies", "حماية من إغراق اتصالات TCP", "النواة", OK,
            "tcp_syncookies مفعّلة.",
            fix="مفيش حاجة مطلوبة.",
            verify="sysctl net.ipv4.tcp_syncookies",
        )
    return Finding(
        "kernel.syncookies", "حماية من إغراق اتصالات TCP", "النواة", WARN,
        f"tcp_syncookies = {value}.",
        why="من غيرها، إغراق بسيط بطلبات اتصال بيمنع الخدمة عن المستخدمين الحقيقيين.",
        fix="sysctl -w net.ipv4.tcp_syncookies=1",
        verify="sysctl net.ipv4.tcp_syncookies",
        evidence=f"tcp_syncookies={value}",
    )


def check_ip_forward(ctx: Ctx) -> Finding:
    value = _sysctl(ctx, "/proc/sys/net/ipv4/ip_forward")
    if value is None:
        return Finding(
            "kernel.ip_forward", "تمرير الحزم بين الواجهات", "النواة", UNKNOWN,
            "/proc/sys/net/ipv4/ip_forward مش مقروء.",
            fix="اتأكد إنك على لينكس.",
            verify="sysctl net.ipv4.ip_forward",
        )
    if value == "0":
        return Finding(
            "kernel.ip_forward", "تمرير الحزم بين الواجهات", "النواة", OK,
            "ip_forward مقفولة، والسيرفر مش بيمرّر ترافيك.",
            fix="مفيش حاجة مطلوبة.",
            verify="sysctl net.ipv4.ip_forward",
        )
    return Finding(
        "kernel.ip_forward", "تمرير الحزم بين الواجهات", "النواة", WARN,
        "ip_forward مفعّلة.",
        why="سيرفر بيمرّر حزم بيبقى راوتر، وأي إعداد ناقص فيه بيفتح الشبكة الداخلية.",
        fix="لو مش راوتر: sysctl -w net.ipv4.ip_forward=0",
        verify="sysctl net.ipv4.ip_forward",
        evidence=f"ip_forward={value}",
    )


# ------------------------------------------------------------ hardening


def check_auditd(ctx: Ctx) -> Finding:
    present = ctx.exists("/usr/sbin/auditd") or ctx.exists("/sbin/auditd")
    if present:
        return Finding(
            "audit.auditd", "تسجيل أحداث النظام (auditd)", "التسجيل", OK,
            "auditd متثبت على النظام.",
            fix="اتأكد إنه شغّال: systemctl is-active auditd",
            verify="systemctl is-active auditd",
        )
    return Finding(
        "audit.auditd", "تسجيل أحداث النظام (auditd)", "التسجيل", WARN,
        "auditd مش موجود على النظام.",
        why="من غير تسجيل على مستوى النواة، مش هتعرف مين عمل إيه بعد الحادثة.",
        fix="apt install auditd\nsystemctl enable --now auditd",
        verify="systemctl is-active auditd",
    )


def check_pending_updates(ctx: Ctx) -> Finding:
    if not ctx.exists("/var/lib/apt/lists") and not ctx.exists("/var/lib/dpkg/status"):
        return Finding(
            "updates.pending", "تحديثات أمنية معلّقة", "التحديثات", UNKNOWN,
            "مفيش بيانات مدير الحزم على النظام ده، فمفيش حاجة نقيسها.",
            why="النظام اللي مابياخدش تحديثات بيتراكم فيه ثغرات معروفة ومتاحة.",
            fix="لو النظام Debian أو Ubuntu: apt update && apt upgrade",
            verify="apt list --upgradable",
        )
    code, out, err = ctx.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"])
    if code != 0:
        return Finding(
            "updates.pending", "تحديثات أمنية معلّقة", "التحديثات", UNKNOWN,
            "أمر المحاكاة مارجعش نتيجة صالحة، فمفيش قياس.",
            fix="شغّل: apt update && apt list --upgradable",
            verify="apt list --upgradable",
            evidence=(err or out)[:200],
        )
    count = len(re.findall(r"^Inst ", out, flags=re.MULTILINE))
    if count == 0:
        return Finding(
            "updates.pending", "تحديثات أمنية معلّقة", "التحديثات", OK,
            "مفيش تحديثات معلّقة حسب محاكاة مدير الحزم.",
            fix="مفيش حاجة مطلوبة.",
            verify="apt list --upgradable",
        )
    return Finding(
        "updates.pending", "تحديثات أمنية معلّقة", "التحديثات", WARN,
        f"{count} حزمة ليها تحديث متاح.",
        why="الحزم اللي مابتتحدثش بتحمل ثغرات معروفة، والاستغلال بيبدأ من نسخة قديمة.",
        fix="apt update && apt upgrade",
        verify="apt list --upgradable",
        evidence=f"pending={count}",
    )




def _installed_versions(ctx: Ctx):
    """إصدارات الحزم اللي عندنا لها CPE، من قاعدة بيانات مدير الحزم."""
    text = ctx.read("/var/lib/dpkg/status")
    if text is None:
        return []
    found = []
    package = None
    for line in text.splitlines():
        if line.startswith("Package: "):
            package = line.split(": ", 1)[1].strip()
        elif line.startswith("Version: ") and package:
            version = line.split(": ", 1)[1].strip()
            base = version.split("-")[0].split(":")[-1]
            if package in nvd.CPE_NAMES and base.count(".") >= 1:
                found.append((package, base))
            package = None
    return found


def check_package_cves(ctx: Ctx) -> Finding:
    """ثغرات معروفة في الحزم المتثبتة، من قاعدة NVD الرسمية."""
    if not ctx.nvd_enabled:
        return Finding(
            "packages.cve", "ثغرات معروفة في الحزم المتثبتة", "التحديثات", UNKNOWN,
            "سؤال NVD مقفول في التشغيل ده.",
            fix="شغّل من غير --no-nvd لو عايز القسم ده.",
            verify="hisn audit",
        )
    packages = _installed_versions(ctx)
    if not packages:
        return Finding(
            "packages.cve", "ثغرات معروفة في الحزم المتثبتة", "التحديثات", UNKNOWN,
            "مفيش حزم معروفة الإصدار في قاعدة بيانات مدير الحزم.",
            fix="اتأكد إن النظام Debian أو Ubuntu وإن /var/lib/dpkg/status مقروء.",
            verify="dpkg -l | head",
        )

    result = nvd.lookup(
        packages,
        fetcher=ctx.nvd_fetcher,
        cache_path=ctx.nvd_cache,
        max_queries=ctx.nvd_max_queries,
    )
    meta = result["meta"]
    usable = [item for item in result["items"] if item.get("source") in ("live", "cache")]
    if not usable:
        return Finding(
            "packages.cve", "ثغرات معروفة في الحزم المتثبتة", "التحديثات", UNKNOWN,
            "قاعدة NVD مش متاحة ومفيش كاش محفوظ، فمفيش قياس.",
            why="من غير بيانات NVD، الحزم المتثبتة ممكن تحمل ثغرات معروفة ومش هنشوفها.",
            fix="شغّل الأداة تاني لما الشبكة تبقى متاحة، أو املأ الكاش بـ hisn nvd-refresh.",
            verify="hisn audit --json",
            evidence=f"failed={meta['failed']}",
        )

    critical = []
    high = []
    for item in result["items"]:
        for cve in item["cves"]:
            label = f"{cve['id']} ({item['package']} {item['version']}, CVSS {cve['score']})"
            if cve["severity"] == "critical":
                critical.append(label)
            elif cve["severity"] == "high":
                high.append(label)

    source_text = (
        "البيانات من NVD الآن."
        if meta["source"] == "live"
        else f"البيانات من كاش بتاريخ {meta['cache_date'] or 'غير معروف'}."
    )

    if critical or high:
        top = (critical + high)[:5]
        return Finding(
            "packages.cve", "ثغرات معروفة في الحزم المتثبتة", "التحديثات", FAIL,
            f"{len(critical)} ثغرة حرجة و{len(high)} عالية في الحزم المتثبتة. {source_text}",
            why="حزمة بإصدار قديم معناها ثغرة معروفة ومتاحة للاستغلال، والتصليح غالباً تحديث واحد.",
            fix="apt update && apt upgrade\nوبعدها راجع: apt list --upgradable",
            verify="hisn audit --json | jq '.findings[] | select(.id==\"packages.cve\")'",
            evidence="; ".join(top),
        )

    if result["vulnerable"]:
        names = [f"{item['package']} {item['version']}" for item in result["vulnerable"]][:5]
        return Finding(
            "packages.cve", "ثغرات معروفة في الحزم المتثبتة", "التحديثات", WARN,
            f"ثغرات متوسطة أو منخفضة في: {', '.join(names)}. {source_text}",
            why="الثغرة المتوسطة بتتحول لخطيرة لما تتجمع مع إعداد تاني، والتحديث أرخص من التحليل.",
            fix="apt update && apt upgrade",
            verify="apt list --upgradable",
            evidence="; ".join(names),
        )

    return Finding(
        "packages.cve", "ثغرات معروفة في الحزم المتثبتة", "التحديثات", OK,
        f"مفيش ثغرات معروفة في {meta['checked']} حزمة اتسأل عنها. {source_text}",
        fix="مفيش حاجة مطلوبة.",
        verify="hisn audit --json",
        evidence=f"checked={meta['checked']}",
    )

CHECKS = [
    check_ssh_password_auth,
    check_ssh_root_login,
    check_ssh_empty_passwords,
    check_uid_zero,
    check_empty_password_hashes,
    check_shadow_permissions,
    check_listeners,
    check_aslr,
    check_syncookies,
    check_ip_forward,
    check_auditd,
    check_pending_updates,
    check_package_cves,
]


def run_all(ctx: Ctx = None):
    ctx = ctx or Ctx()
    findings = []
    for check in CHECKS:
        try:
            findings.append(check(ctx))
        except Exception as exc:  # فحص واحد ميفشّلش التقرير كله
            findings.append(
                Finding(
                    check.__name__, check.__name__, "عام", UNKNOWN,
                    f"الفحص نفسه وقع: {type(exc).__name__}: {exc}",
                    fix="ده خطأ في الأداة نفسها، لازم يتصلح مش يتخطى.",
                    verify="hisn checks",
                )
            )
    return findings


def summarize(findings) -> dict:
    counts = {OK: 0, WARN: 0, FAIL: 0, UNKNOWN: 0}
    for finding in findings:
        counts[finding.state] = counts.get(finding.state, 0) + 1
    return counts
