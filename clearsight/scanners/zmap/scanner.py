import subprocess

from dice.sdk import Flags, Module, flag
from dice.shared.repository import SRepo


class ZMapFlags(Flags):
    binary: str = flag("zmap", "Path to binary")
    output: str = flag("zgrab2.jsonl", "Path to the output file")
    config: str = flag("multiple.ini", "Path to the configuration file")
    logs: str = flag("zgrab2.log", "Path to logs file")
    blacklist: str = flag("blacklist.conf", "Path to blacklist file")
    whitelist: str | None = flag(None, "Path to whitelist file")
    summary: str | None = flag(None, "Path to summary")


def zmap(flags: ZMapFlags) -> None:
    args = [
        flags.binary,
        "--config",
        flags.config,
        "--output-file",
        flags.output,
        "--log-directory",
        flags.logs,
        "--blocklist-file",
        flags.blacklist,
    ]

    if flags.summary:
        args.extend(
            [
                "--metadata-file",
                flags.summary,
            ]
        )

    if flags.whitelist:
        args.extend(["--allowlist-file", flags.whitelist])

    subprocess.run(args, check=True).check_returncode()


def run(repo: SRepo, flags: ZMapFlags, logger) -> None:
    zmap(flags)


def zmap_scanner() -> Module:
    return Module(
        "s",
        "zmap",
        flags=ZMapFlags,
        run_fn=run,
    )
