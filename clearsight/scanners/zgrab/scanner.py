import subprocess

from dice.sdk import Flags, Module, flag
from dice.shared.repository import SRepo


class ZGrabFlags(Flags):
    binary: str = flag("zmap", "Path to binary")
    input: str = flag("targets.csv", "Input file")
    output: str = flag("zgrab2.jsonl", "Path to the output file")
    config: str = flag("multiple.ini", "Path to the configuration file")
    logs: str = flag("zgrab2.log", "Path to logs file")
    blacklist: str = flag("blacklist.conf", "Path to blacklist file")


def zgrab(flags: ZGrabFlags) -> None:
    args = [
        flags.binary,
        "multiple",
        "-c",
        flags.config,
        "-f",
        flags.input,
        "-o",
        flags.output,
        "-l",
        flags.logs,
        "-b",
        flags.blacklist,
        "--senders=3000",
        "--prometheus",
        "localhost:8000",
        "--flush",
    ]
    subprocess.run(args, check=True).check_returncode()


def run(repo: SRepo, flags: ZGrabFlags, logger) -> None:
    zgrab(flags)


def dice_scanner() -> Module:
    return Module(
        "s",
        "zgrab",
        flags=ZGrabFlags,
        run_fn=run,
    )
