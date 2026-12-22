"""One web server per address: find a running one before the app loads, and wait for the new one to answer.

Nothing here imports the app or reads the session token.
"""

from __future__ import annotations

import errno
import http.client
import json
import os
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from ..core.jobs import default_state_path

HEALTH_PATH = "/api/health"
PROBE_SECONDS = 2.0
POLL_SECONDS = 0.2
START_WAIT_SECONDS = 60.0

RUNNING_MESSAGE = """RapidTriage가 이미 실행 중입니다: {url}
처음 실행할 때 열린 브라우저 창을 그대로 사용하세요.
그 창을 닫았다면, 처음 실행한 콘솔 창에 표시된 '#token='이 들어 있는 주소를 브라우저에 붙여 넣으세요.
다시 시작하려면 처음 실행한 콘솔 창에서 Ctrl+C로 종료한 뒤 실행하세요. 진행 중인 처리 작업이 있으면 끝난 뒤에 종료하세요."""
STARTING_MESSAGE = """다른 RapidTriage가 {url} 주소로 시작하는 중이지만 아직 응답하지 않습니다.
잠시 기다린 뒤 다시 실행하세요. 계속 같으면 먼저 실행한 콘솔 창을 닫은 뒤 다시 실행하세요."""
PORT_TAKEN_MESSAGE = """포트 {port}번을 사용할 수 없어 RapidTriage를 시작하지 못했습니다. 다른 프로그램이 사용 중이거나 Windows가 예약한 포트입니다.
다른 포트로 실행하세요. 예: rapidtriage web --port {other}"""


class ServerAlreadyRunning(Exception):
    """The address cannot be served by this process; the message (Korean) says what to do."""


def browser_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _reachable_host(host: str) -> str:
    return {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)


def _health_answer(host: str, port: int) -> tuple[int, object] | None:
    """Status and JSON body of ``/api/health`` at the address; ``None`` when nothing answers HTTP there."""
    connection = http.client.HTTPConnection(_reachable_host(host), port, timeout=PROBE_SECONDS)
    try:
        connection.request("GET", HEALTH_PATH, headers={"Host": f"127.0.0.1:{port}"})
        response = connection.getresponse()
        data = response.read(4096)
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()
    try:
        return response.status, json.loads(data)
    except ValueError:
        return response.status, None


def is_rapidtriage(host: str, port: int) -> bool:
    """Whether a RapidTriage server answers at the address (its health route asks for a token when auth is on)."""
    answer = _health_answer(host, port)
    if answer is None or not isinstance(answer[1], dict):
        return False
    status, body = answer
    return body == {"status": "ok"} if status == 200 else status in {401, 403} and "RapidTriage" in str(body.get("detail"))


def port_is_free(host: str, port: int) -> bool:
    """Whether this process could listen on every address of ``host``; other bind errors are left to the server."""
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
    except OSError:
        return True
    for family, kind, protocol, _name, address in addresses:
        try:
            with socket.socket(family, kind, protocol) as probe:
                if os.name != "nt":
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(address)
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE or (os.name == "nt" and exc.errno == errno.EACCES):
                return False
    return True


def _lock(path: Path) -> int | None:
    """A descriptor holding the lock on ``path`` until closed (or this process ends); ``None`` when it is held."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(descriptor)
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
            return None
        raise
    return descriptor


@contextmanager
def claimed_address(host: str, port: int) -> Iterator[None]:
    """Hold ``host``:``port`` for this process, or raise :class:`ServerAlreadyRunning`.

    The app takes seconds to load before it listens, so a double click starts two processes that
    both see a free port. A lock file beside the run list makes the second one wait for the first.
    """
    url = f"http://{browser_host(_reachable_host(host))}:{port}"
    deadline = time.monotonic() + START_WAIT_SECONDS
    while True:
        try:
            descriptor = _lock(default_state_path().with_name(f"web-{port}.lock"))
        except OSError:
            descriptor = -1
        if descriptor is not None:
            break
        if is_rapidtriage(host, port):
            raise ServerAlreadyRunning(RUNNING_MESSAGE.format(url=url))
        if time.monotonic() >= deadline:
            raise ServerAlreadyRunning(STARTING_MESSAGE.format(url=url))
        time.sleep(POLL_SECONDS)
    try:
        if not port_is_free(host, port):
            running = is_rapidtriage(host, port)
            raise ServerAlreadyRunning(
                RUNNING_MESSAGE.format(url=url) if running else PORT_TAKEN_MESSAGE.format(port=port, other=port % 65535 + 1)
            )
        yield
    finally:
        if descriptor != -1:
            os.close(descriptor)


@contextmanager
def when_server_answers(host: str, port: int, action: Callable[[], object]) -> Iterator[None]:
    """Run ``action`` once in the background when the server started inside the block answers."""
    stopped = threading.Event()

    def wait() -> None:
        while not stopped.wait(POLL_SECONDS):
            if _health_answer(host, port) is not None:
                action()
                return

    threading.Thread(target=wait, name="rapidtriage-open-browser", daemon=True).start()
    try:
        yield
    finally:
        stopped.set()
