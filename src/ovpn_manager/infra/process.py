from __future__ import annotations

import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ovpn_manager.domain.errors import OvpnManagerError

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str


class ProcessRunner:
    """统一外部进程调用封装，按目标工具显式区分字符集并隐藏控制台窗口。"""

    def run(
        self,
        cmd: Sequence[str | Path],
        *,
        timeout: float = 60.0,
        encoding: str = "utf-8",
        env_overrides: Mapping[str, str] | None = None,
        cwd: Path | None = None,
    ) -> ProcessResult:
        argv = [str(part) for part in cmd]
        run_env: dict[str, str] | None = None
        if env_overrides:
            run_env = dict(os.environ)
            run_env.update(env_overrides)

        res = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
            env=run_env,
            cwd=str(cwd) if cwd is not None else None,
            check=False,
        )
        return ProcessResult(
            returncode=res.returncode,
            stdout=res.stdout or "",
            stderr=res.stderr or "",
        )

    def run_checked(
        self,
        cmd: Sequence[str | Path],
        *,
        action: str,
        error_cls: type[OvpnManagerError] = OvpnManagerError,
        ok_codes: tuple[int, ...] = (0,),
        timeout: float = 60.0,
        encoding: str = "utf-8",
        env_overrides: Mapping[str, str] | None = None,
        cwd: Path | None = None,
    ) -> ProcessResult:
        argv = [str(part) for part in cmd]
        try:
            result = self.run(
                argv,
                timeout=timeout,
                encoding=encoding,
                env_overrides=env_overrides,
                cwd=cwd,
            )
        except FileNotFoundError as exc:
            raise error_cls(f"{action}失败：未找到可执行程序 {argv[0]}（{exc}）。") from exc
        except subprocess.TimeoutExpired as exc:
            raise error_cls(f"{action}超时（>{timeout:g}s）。") from exc
        except OSError as exc:
            raise error_cls(f"{action}失败：{exc}") from exc

        if result.returncode not in ok_codes:
            detail = (result.stderr or result.stdout).strip()
            suffix = f"：{detail[:1200]}" if detail else ""
            raise error_cls(f"{action}失败（退出码 {result.returncode}）{suffix}")

        return result


__all__ = [
    "CREATE_NO_WINDOW",
    "ProcessResult",
    "ProcessRunner",
]
