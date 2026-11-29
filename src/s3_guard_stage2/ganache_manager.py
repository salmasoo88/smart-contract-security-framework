"""Project-managed Ganache support for the reconstructed Stage-2 dashboard.

Ganache is always an explicit loopback-only execution environment.  This module
does not start a public-network client and does not silently fall back to PyEVM.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import os
import shutil
import subprocess
import time
from typing import Any


@dataclass(frozen=True)
class GanacheConfig:
    host: str = "127.0.0.1"
    port: int = 8545
    chain_id: int = 1337
    accounts: int = 5
    default_balance_ether: int = 100
    block_gas_limit: int = 8_000_000

    @property
    def rpc_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def validate(self) -> None:
        if self.host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Ganache must bind to a loopback address.")


@dataclass(frozen=True)
class GanacheStatus:
    executable: str | None
    rpc_url: str
    reachable: bool
    chain_id: int | None = None
    accounts: tuple[str, ...] = ()
    balances_wei: tuple[int, ...] = ()
    error: str | None = None


def find_ganache() -> str | None:
    """Return a local Ganache executable, without invoking npm or network."""
    configured = os.getenv("S3_GUARD_GANACHE_EXECUTABLE")
    candidates = [
        configured,
        shutil.which("ganache"),
        shutil.which("ganache-cli"),
        str(Path(__file__).resolve().parents[2] / "tools" / "ganache" / "node_modules" / ".bin" / "ganache.cmd"),
    ]
    return next((candidate for candidate in candidates if candidate and Path(candidate).is_file()), None)


def inspect_ganache(config: GanacheConfig = GanacheConfig()) -> GanacheStatus:
    """Inspect only a configured local endpoint."""
    config.validate()
    executable = find_ganache()
    try:
        from web3 import HTTPProvider, Web3
        web3 = Web3(HTTPProvider(config.rpc_url, request_kwargs={"timeout": 2}))
        if not web3.is_connected():
            return GanacheStatus(executable, config.rpc_url, False, error="Ganache RPC is not reachable.")
        accounts = tuple(str(account) for account in web3.eth.accounts)
        return GanacheStatus(
            executable, config.rpc_url, True, int(web3.eth.chain_id), accounts,
            tuple(int(web3.eth.get_balance(account)) for account in accounts),
        )
    except Exception as error:
        return GanacheStatus(executable, config.rpc_url, False, error=f"{type(error).__name__}: {error}")


class GanacheProcess:
    """A deliberately small lifecycle wrapper for one dashboard-owned Ganache."""
    def __init__(self, config: GanacheConfig = GanacheConfig()) -> None:
        config.validate()
        self.config = config
        self.process: subprocess.Popen[str] | None = None

    def start(self, timeout_seconds: float = 10.0) -> GanacheStatus:
        existing = inspect_ganache(self.config)
        if existing.reachable:
            return existing
        executable = find_ganache()
        if executable is None:
            return GanacheStatus(None, self.config.rpc_url, False, error="Ganache executable was not found on PATH.")
        command = [
            executable, "--server.host", self.config.host, "--server.port", str(self.config.port),
            "--chain.chainId", str(self.config.chain_id), "--wallet.totalAccounts", str(self.config.accounts),
            "--wallet.defaultBalance", str(self.config.default_balance_ether),
            "--miner.blockGasLimit", str(self.config.block_gas_limit), "--logging.quiet",
        ]
        try:
            # A project-local Ganache is paired with the portable Node runtime
            # installed by this reconstruction, rather than depending on a
            # machine-wide Node installation.
            environment = os.environ.copy()
            node_directory = Path(__file__).resolve().parents[2] / "tools" / "node-v26.13.1-win-x64"
            if node_directory.is_dir():
                environment["PATH"] = str(node_directory) + os.pathsep + environment.get("PATH", "")
            self.process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=environment)
        except OSError as error:
            return GanacheStatus(executable, self.config.rpc_url, False, error=f"Could not start Ganache: {error}")
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            status = inspect_ganache(self.config)
            if status.reachable:
                return status
            if self.process.poll() is not None:
                return GanacheStatus(executable, self.config.rpc_url, False, error="Ganache exited during startup.")
            time.sleep(0.1)
        return GanacheStatus(executable, self.config.rpc_url, False, error="Timed out waiting for local Ganache RPC.")

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            if os.name == "nt":
                # Ganache's .cmd launcher spawns node.exe. Terminating only the
                # launcher leaves the local RPC alive, so close its process tree.
                subprocess.run(["taskkill", "/PID", str(self.process.pid), "/T", "/F"], capture_output=True, check=False)
            else:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()

    def metadata(self) -> dict[str, Any]:
        return {"environment": "ganache", "configuration": asdict(self.config), "status": asdict(inspect_ganache(self.config))}
