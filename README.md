# Hisn — حِصن

**A Linux server hardening auditor that writes the report in Arabic, and refuses to call an unmeasured check a pass.**

![A Hisn report](docs/report.png)

Hisn reads the configuration that actually decides how exposed a server is, measures it, and prints one self-contained Arabic HTML report. Every finding carries four things: what it means, the risk, the exact command that fixes it, and one command that proves the fix worked.

## The rule the tool is built on

A check that cannot measure something returns `unknown` and prints the reason. It never returns `ok` because it could not read a file. The summary line says it out loud: `unknown is not a pass`.

That sounds obvious until you watch a scanner report a green board on a machine where every check silently failed to read anything. Hisn is built the other way around: `unknown` is a state you have to resolve, not a blank you get to ignore.

## Known CVEs in the installed packages

Hisn reads the version of the packages it knows a CPE for (OpenSSH, nginx, Apache, PHP, sudo) from the
package database and asks the official NVD database what it holds for that exact version. The report gains
a section that says which packages carry known CVEs and how serious they are.

- **No key needed.** NVD's free limit is 5 requests per 30 seconds, so requests are spaced, capped per run
  (`--nvd-max-queries`, default 4), and duplicates come from memory.
- **A local cache** at `~/.cache/hisn/nvd.json` holds every answer for seven days. If NVD is down or rate
  limiting, the last answer is used and the finding says which date it came from. With no data at all the
  finding is `unknown`, never `ok`.
- **Only the package name and version leave the machine.**
- `--no-nvd` turns it off.

## What it checks

13 checks. Twelve of them are local; the thirteenth asks NVD about installed package versions:

| Area | Checks |
| --- | --- |
| SSH | password authentication, root login, empty passwords |
| Accounts | extra UID 0 accounts, accounts with no password hash, `/etc/shadow` permissions |
| Network | listening ports and whether they are bound to all interfaces |
| Kernel | ASLR, TCP syncookies, IP forwarding |
| Logging | `auditd` present |
| Updates | pending package updates by simulation, and known CVEs in installed packages from NVD |

## Run it

Python 3.8 or newer, standard library only. Nothing to install.

```bash
git clone <this repo> && cd hisn
python3 bin/hisn audit --html report.html
```

The report is one HTML file with no JavaScript and no external assets. It can be attached to an email or kept as a before/after record.

More:

```bash
# JSON, for anything that wants to read the result
python3 bin/hisn audit --json result.json

# CI gate: exit code 1 when anything is a fail
python3 bin/hisn audit --fail-on fail

# The check list
python3 bin/hisn checks

# Audit a mounted image or a chroot instead of the running system
python3 bin/hisn audit --root /mnt/target --html report.html
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Nothing at or above the `--fail-on` level |
| 1 | Something at or above the `--fail-on` level |
| 2 | Wrong usage |

## Tests

46 tests, no dependencies, run with the standard library:

```bash
python3 -m unittest discover -s tests -t .
```

The suite covers each check against a fixture tree (an `sshd_config` with password auth on, an extra UID 0 account, a world-readable `/etc/shadow`, a listener bound to `0.0.0.0`, a sysctl file at the wrong value, a package manager that fails), plus the two rules that matter most: every non-ok finding has a reason, and every value taken from the system is escaped before it reaches the HTML.

Checks that need a fixture use `--root`, so the suite never touches the machine it runs on, except one smoke test that runs the real audit and asserts it does not crash.

## Design notes

- **No dependencies.** A tool that audits a server should not add packages to it, and there is no supply chain to trust.
- **Root is optional.** Without root, the checks that need it return `unknown` with the reason instead of guessing.
- **No network.** Nothing leaves the machine, and there is nothing to phone home to.
- **One report file.** No JavaScript, no external CSS, no fonts to load, and every value from the system is escaped.

## Roadmap

- CIS Benchmark mapping per check, with the exact control number
- A second report view for a non-technical reader
- More checks: sudoers, cron permissions, world-writable files, SSH key permissions, firewall rules read through `nft`
- `--fix` that prints a patch instead of applying one

## License

MIT. See `LICENSE`.
