"""OS command execution sink wrappers (`subprocess.Popen` / `subprocess.run` / `os.system`)."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from typing import Any, Optional

from xdr_rasp.bridge.native import RaspAgent, resolve_agent
from xdr_rasp.bridge.tlv import Verdict
from xdr_rasp.context.scope import RequestContext, current_request


def _normalize_command(
    args: Any,
    *,
    shell: bool = False,
    executable: Any = None,
) -> tuple[str, list[str], bool]:
    if isinstance(args, (str, bytes, os.PathLike)):
        text = os.fsdecode(args)
        if shell:
            return (text, [], True)
        prog = os.fsdecode(executable) if executable is not None else text
        return (prog, [], False)

    if isinstance(args, Sequence):
        items = [os.fsdecode(item) for item in args]
        if not items:
            prog = os.fsdecode(executable) if executable is not None else ""
            return (prog, [], shell)
        if shell:
            return (items[0], items[1:], True)
        prog = os.fsdecode(executable) if executable is not None else items[0]
        return (prog, items[1:], False)

    text = str(args)
    return (text, [], shell)


def check_command(
    args: Any,
    *,
    shell: bool = False,
    executable: Any = None,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Verdict:
    """Evaluates an OS command invocation (shell injection & direct `argv[]` flag injection)."""
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()
    program, cmd_args, via_shell = _normalize_command(
        args,
        shell=shell,
        executable=executable,
    )
    active_req = req if req is not None else current_request()
    return active_agent.eval_command(
        program,
        cmd_args,
        via_shell=via_shell,
        req=active_req,
        raise_on_block=True,
    )


def safe_popen(
    args: Any,
    *pargs: Any,
    agent: Optional[RaspAgent] = None,
    shell: bool = False,
    executable: Any = None,
    **kwargs: Any,
) -> subprocess.Popen[Any]:
    """Protected drop-in wrapper for `subprocess.Popen`."""
    check_command(args, shell=shell, executable=executable, agent=agent)
    return subprocess.Popen(args, *pargs, shell=shell, executable=executable, **kwargs)


def safe_run(
    args: Any,
    *pargs: Any,
    agent: Optional[RaspAgent] = None,
    shell: bool = False,
    executable: Any = None,
    **kwargs: Any,
) -> subprocess.CompletedProcess[Any]:
    """Protected drop-in wrapper for `subprocess.run`."""
    check_command(args, shell=shell, executable=executable, agent=agent)
    return subprocess.run(args, *pargs, shell=shell, executable=executable, **kwargs)


def safe_check_output(
    args: Any,
    *pargs: Any,
    agent: Optional[RaspAgent] = None,
    shell: bool = False,
    executable: Any = None,
    **kwargs: Any,
) -> Any:
    """Protected drop-in wrapper for `subprocess.check_output`."""
    check_command(args, shell=shell, executable=executable, agent=agent)
    return subprocess.check_output(
        args,
        *pargs,
        shell=shell,
        executable=executable,
        **kwargs,
    )


def safe_system(
    command: str | os.PathLike[str],
    *,
    agent: Optional[RaspAgent] = None,
) -> int:
    """Protected drop-in wrapper for `os.system`."""
    cmd_str = os.fsdecode(command)
    check_command(cmd_str, shell=True, agent=agent)
    return os.system(cmd_str)
