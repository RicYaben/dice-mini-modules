# This scanner is a wrapper for zmap and zgrab2. It a single strategy, taking zmap and piping to zgrab2.

import os
import subprocess
from collections.abc import Generator
from datetime import datetime
from pathlib import Path
from sys import prefix
from time import sleep

import ujson
from dice.sdk import Flags, Module, flag
from dice.shared.repository import SRepo
from scanners.zgrab.scanner import ZGrabFlags, zgrab
from scanners.zmap.scanner import ZMapFlags, zmap
from sqlalchemy import join


class PipeFlags(Flags):
    mode: str = flag("map", "Mode of operation: map")
    input: str = flag("zmap.jsonl", "Input file")
    output: str = flag("pipe.csv", "Path to the output file")
    config: str | None = flag(None, "Path to the configuration file")


class StateFlags(Flags):
    id: str | None = flag(None, "ID of the scan")
    name: str | None = flag(None, "Name of the scan")
    output: str | None = flag(None, "Path to the scan")
    resume: bool = flag(True, "Resume a previous scan")


class SurveyFlags(Flags):
    iterations: int = flag(1, "Number of iterations")
    delay: int = flag(0, "Delay before starting the survey in seconds")
    prefix: str | None = flag(None, "Prefix for survey scans")
    join: str | None = flag(None, "Join string for survey scans")


class ConfigFlags(Flags):
    fpath: str | None = flag(None, "Path to config folder")
    mode: str = flag("map", "Mode of operation: map")
    pipe: str = flag("pipe", "Path to Pipe binary")
    zmap: str = flag("zmap", "Path to ZMap binary")
    zgrab: str = flag("zgrab", "Path to ZGrab binary")


class DICEFlags(Flags):
    state: StateFlags
    survey: SurveyFlags
    conf: ConfigFlags


class FlagsBuilder:
    def __init__(self, cfg: Path, mode: str, out: Path):
        self.results = out / "results"
        self.logs = out / "logs"

        self.cfg = cfg
        self.wlist = str(self.cfg / "whitelist.conf")
        self.blist = str(self.cfg / "blocklist.conf")

        self.mode = mode
        self.zm_out = str(self.results / "zmap.jsonl")

        self.zg_input = str(self.results / "targets.csv")
        self.zg_conf = str(self.cfg / "multi.ini")

        self.p_out = str(self.results / "pipe.csv")
        self.p_conf = (
            str(self.cfg / "pipe.json") if self.mode == "map" else self.zg_conf
        )

    def zmap(self, bin: Path) -> ZMapFlags:
        return ZMapFlags(
            binary=str(bin),
            config=str(self.cfg / "zmap.conf"),
            blocklist=self.blist,
            whitelist=self.wlist,
            output=self.zm_out,
            logs=self.logs,
            meta=str(self.logs / "zmap_summary.json"),
        )

    def pipe(self, bin: Path) -> PipeFlags:
        return PipeFlags(
            binary=str(bin),
            mode=self.mode,
            input=self.zm_out,
            output=self.p_out,
            config=self.p_conf,
        )

    def zgrab(self, bin: Path) -> ZGrabFlags:
        return ZGrabFlags(
            binary=str(bin),
            output=str(self.results / "zgrab.jsonl"),
            input=self.zg_input,
            config=self.zg_conf,
            whitelist=self.wlist,
            blocklist=self.blist,
        )


class State:
    def __init__(
        self,
        name: str | None = None,
        id: str | None = None,
        output: str | None = None,
    ) -> None:

        base = Path(output) if output else Path(os.getcwd())
        id = id or datetime.now().isoformat()

        self._dpath = base / "_".join(filter(None, [name, id]))
        self._curr = 1

    @property
    def fpath(self) -> Path:
        return self._dpath

    @property
    def spath(self) -> Path:
        return self.fpath / "state.json"

    @property
    def iteration(self) -> int:
        return self._curr

    @iteration.setter
    def iteration(self, it: int) -> "State":
        self._curr = it
        return self

    def update(self) -> int:
        self.iteration += 1
        return self.iteration

    def load(self) -> "State":
        if not self.spath.exists():
            return self

        with open(self.spath, "r") as f:
            data = ujson.load(f)
            self.iterations = data.get("iteration", self.iteration)
        return self

    def save(self) -> None:
        fpath = self.fpath / "state.json"
        os.makedirs(fpath, exist_ok=True)
        with open(fpath, "+w") as f:
            ujson.dump(
                {"iteration": self.iteration},
                f,
                indent=4,
            )

    def survey(self, flags: SurveyFlags) -> Generator[Path]:
        def prepare(p, j):
            def do(i):
                if p and j:
                    return self._dpath / j.join(p, i)
                return self._dpath / i

            return do

        prep = prepare(prefix, join)
        while self.iteration <= flags.iterations:
            yield prep(str(self.iteration))
            self.update()


def state(flags: StateFlags) -> State:
    s = State(flags.name, flags.id, flags.output)
    if flags.resume:
        s = s.load()
    return s


def deduplicate(fpath: str, out: str): ...


def pipe(flags: PipeFlags) -> None:
    args = [
        "pipe",
        "--mode",
        flags.mode,
        "-c",
        flags.config,
        "-i",
        flags.input,
        "-o",
        flags.output,
        "-w",
        1000,
        "-f",
        "ip,host,trigger,port",
    ]
    subprocess.run(args, check=True).check_returncode()


def scan(cfg: ConfigFlags, out: Path) -> None:
    cfgp = Path(cfg.fpath if cfg.fpath else ".")
    b = FlagsBuilder(cfgp, cfg.mode, out)
    zmflags = b.zmap(cfgp)
    pflags = b.pipe(cfgp)
    zgflags = b.zgrab(cfgp)

    zmap(zmflags)
    pipe(pflags)
    deduplicate(pflags.output, zgflags.input)
    zgrab(zgflags)


def resume(flags: DICEFlags) -> None:
    s = state(flags.state)
    surv = flags.survey
    for fscan in s.survey(surv):
        scan(flags.conf, fscan)
        s.save()
        sleep(surv.delay)


def run(repo: SRepo, flags: DICEFlags, logger) -> None:
    resume(flags)


def dice_scanner() -> Module:
    return Module(
        "s",
        "dice",
        flags=DICEFlags,
        run_fn=run,
    )
