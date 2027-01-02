"""Entry points behind the Windows bundle's .bat files: start the web console, or check the installation.

Runs from the bundle's own Python (``app\\python``) and writes nothing inside the bundle: settings,
the run list and the lock file go to the user's app data folder. Failures are told in Korean with
the next step; the .bat file keeps the window open.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import os
import socket
import sys
import threading
import traceback
import webbrowser
from pathlib import Path

try:
    import msvcrt
except ImportError:
    msvcrt = None

BUNDLE_ROOT = Path(os.path.abspath(__file__)).parents[1]
SUMS_NAME = "SHA256SUMS"
HOST = "127.0.0.1"
DEFAULT_PORT = 8765
PORT_ATTEMPTS = 20
LOCK_OFFSET = 1 << 20
CONSOLE_MUTEX = "RapidTriage-Console"
OPEN_EVENT = "Local\\RapidTriage-Console-Open"
CHECK_HINT = "check-rapidtriage.bat를 실행해 점검 결과를 확인하세요."
EXTRACT_AGAIN = "ZIP 파일 전체를 새 폴더에 다시 압축 해제하고, 백신이 파일을 격리했는지 확인하세요."


def fail(cause: str, action: str) -> int:
    print(f"\n[오류] {cause}\n[조치] {action}", file=sys.stderr, flush=True)
    return 1


def damaged_files(root: Path) -> tuple[int, list[str]]:
    """How many files SHA256SUMS lists, and those missing or altered; ``ValueError`` when the list is damaged or empty."""
    entries = [line.split("  ", 1) for line in (root / SUMS_NAME).read_text(encoding="utf-8").splitlines() if line]
    if not entries:
        raise ValueError(SUMS_NAME)
    damaged = []
    for expected, name in entries:
        try:
            actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
        except FileNotFoundError:
            damaged.append(f"{name} (없음)")
            continue
        except OSError as exc:
            damaged.append(f"{name} (읽을 수 없음: {exc.strerror})")
            continue
        if actual != expected:
            damaged.append(f"{name} (내용이 다름)")
    return len(entries), damaged


def take_lock(descriptor: int) -> bool:
    """Lock a byte beyond the content, so another process can still read the port; ``False`` when it is taken."""
    os.lseek(descriptor, LOCK_OFFSET, os.SEEK_SET)
    try:
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror == 33 or (winerror is None and exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}):
            return False
        raise
    return True


def announce_running() -> None:
    """Hold the mutex installer.iss checks (AppMutex) until this process ends."""
    ctypes.windll.kernel32.CreateMutexW(None, False, CONSOLE_MUTEX)


def kernel32() -> ctypes.WinDLL:
    library = ctypes.WinDLL("kernel32")
    for name in ("CreateEventW", "OpenEventW"):
        getattr(library, name).restype = ctypes.c_void_p
    for name in ("SetEvent", "CloseHandle"):
        getattr(library, name).argtypes = [ctypes.c_void_p]
    library.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    return library


def open_browser_when_asked(port: int) -> None:
    """Open the console of this process again each time :func:`ask_to_open_browser` signals its event.

    WHY: the token opens every evidence record of the console. It stays in the memory of this process: the second start only
    signals, and only a process of the same Windows session can."""
    library = kernel32()
    event = library.CreateEventW(None, False, False, f"{OPEN_EVENT}-{port}")

    def wait() -> None:
        while event and library.WaitForSingleObject(event, 0xFFFFFFFF) == 0:
            token = os.environ.get("RAPIDTRIAGE_AUTH_TOKEN")
            if not port_is_free(port):
                webbrowser.open(f"http://{HOST}:{port}/" + (f"#token={token}" if token else ""))

    threading.Thread(target=wait, name="open-browser-again", daemon=True).start()


def ask_to_open_browser(port: str) -> bool:
    """Ask the running console on ``port`` to open the browser; ``False`` when no console waits for it."""
    library = kernel32()
    modify_state = 0x0002
    event = library.OpenEventW(modify_state, False, f"{OPEN_EVENT}-{port}")
    if not event:
        return False
    try:
        any_process = 0xFFFFFFFF
        ctypes.WinDLL("user32").AllowSetForegroundWindow(ctypes.c_uint32(any_process))
        return bool(library.SetEvent(event))
    finally:
        library.CloseHandle(event)


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            probe.bind((HOST, port))
        except OSError:
            return False
    return True


def start(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="start-rapidtriage.bat", description="RapidTriage 웹 콘솔을 시작합니다.")
    parser.add_argument("--port", type=int, help=f"콘솔 포트(기본 {DEFAULT_PORT}, 사용 중이면 다음 빈 포트)")
    parser.add_argument("--no-browser", action="store_true", help="브라우저를 자동으로 열지 않음")
    args = parser.parse_args(argv)

    from rapidtriage import __version__
    from rapidtriage.core.doctor import default_app_data_dir

    print(f"RapidTriage {__version__}")
    data_dir = default_app_data_dir()
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        os.chdir(data_dir)
        lock = os.open(data_dir / "console.lock", os.O_RDWR | os.O_CREAT | os.O_BINARY)
    except OSError as exc:
        return fail(
            f"사용자 데이터 폴더에 쓸 수 없습니다: {data_dir} ({exc.strerror})",
            "디스크 여유 공간과 폴더 권한을 확인한 뒤 다시 실행하세요.",
        )
    try:
        return serve(args, lock)
    finally:
        os.close(lock)


def serve(args: argparse.Namespace, lock: int) -> int:
    from rapidtriage.cli import app_main

    try:
        acquired = take_lock(lock)
        if not acquired:
            os.lseek(lock, 0, os.SEEK_SET)
            running = os.read(lock, 16).decode("ascii", errors="replace")
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, errno.ENOSYS} or getattr(exc, "winerror", None) == 50:
            return fail("콘솔 폴더의 파일 잠금 미지원으로 시작하지 않았습니다.", "파일 잠금을 지원하는 로컬 드라이브를 사용하세요.")
        return fail(f"콘솔 잠금 파일을 확인할 수 없습니다 ({exc}).", "드라이브 연결과 폴더 권한을 확인한 뒤 다시 실행하세요.")
    if not acquired:
        if not running.isdecimal() or not 1 <= int(running) <= 65535:
            return fail("콘솔 잠금 파일에서 포트 번호를 확인할 수 없습니다.", "먼저 시작한 콘솔 창을 확인하고 잠시 뒤 다시 실행하세요.")
        if not (args.no_browser or os.environ.get("RAPIDTRIAGE_NO_BROWSER")) and ask_to_open_browser(running):
            print("RapidTriage가 이미 실행 중이어서 그 화면을 브라우저에 다시 열었습니다.")
            return 0
        return fail(
            f"RapidTriage가 이미 실행 중입니다(http://{HOST}:{running}/).",
            "이미 열린 RapidTriage 창에 표시된 주소(#token= 뒤까지 전부)를 브라우저에 붙여 넣으세요. "
            "다시 시작하려면 그 창을 닫고 실행하세요.",
        )
    ports = [args.port] if args.port else list(range(DEFAULT_PORT, DEFAULT_PORT + PORT_ATTEMPTS))
    port = next((candidate for candidate in ports if port_is_free(candidate)), None)
    if port is None:
        return fail(
            f"{HOST}의 포트 {ports[0]}번" + (f"~{ports[-1]}번이 모두" if len(ports) > 1 else "이") + " 사용 중입니다.",
            "포트를 쓰는 프로그램을 닫거나 start-rapidtriage.bat --port 9000처럼 다른 포트를 지정하세요.",
        )
    announce_running()
    os.ftruncate(lock, 0)
    os.lseek(lock, 0, os.SEEK_SET)
    os.write(lock, str(port).encode("ascii"))
    open_browser_when_asked(port)
    if port != DEFAULT_PORT and not args.port:
        print(f"포트 {DEFAULT_PORT}번을 다른 프로그램이 쓰고 있어 {port}번을 사용합니다.")
    if args.no_browser:
        os.environ["RAPIDTRIAGE_NO_BROWSER"] = "1"
        print("아래 주소(#token= 뒤까지 전부)를 브라우저에 붙여 넣으세요.")
    else:
        print("잠시 뒤 브라우저가 열립니다. 열리지 않으면 아래 주소(#token= 뒤까지 전부)를 브라우저에 붙여 넣으세요.")
    print("이 창을 닫거나 Ctrl+C를 누르면 RapidTriage가 종료됩니다. 분석 중에는 닫지 마세요.\n", flush=True)
    code = app_main(["web", "--host", HOST, "--port", str(port)])
    print("\nRapidTriage를 종료했습니다.")
    return code


def check(argv: list[str]) -> int:
    argparse.ArgumentParser(prog="check-rapidtriage.bat", description="배포 파일과 실행 환경을 점검합니다.").parse_args(argv)
    print("배포 파일을 확인하는 중입니다...", flush=True)
    try:
        count, damaged = damaged_files(BUNDLE_ROOT)
    except OSError as exc:
        return fail(f"파일 목록 {SUMS_NAME}를 읽지 못했습니다({exc.strerror}).", EXTRACT_AGAIN)
    except ValueError:
        return fail(f"파일 목록 {SUMS_NAME}가 비었거나 손상되어 배포 파일을 확인할 수 없습니다.", EXTRACT_AGAIN)
    if damaged:
        print("\n".join(f"  - {line}" for line in damaged))
        return fail(f"배포 파일 {count}개 중 {len(damaged)}개가 없거나 손상되었습니다.", EXTRACT_AGAIN)
    print(f"배포 파일 {count}개가 모두 정상입니다.\n")

    from rapidtriage.cli import app_main
    from rapidtriage.core.doctor import default_app_data_dir

    data_dir = default_app_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chdir(data_dir)
    code = app_main(["doctor", "--strict"])
    if code:
        return fail("실행 환경에 문제가 있습니다.", "위 목록에서 [ERROR] 항목과 그 아래 Fix 내용을 확인하세요.")
    print("\n점검 결과: 실행할 수 있습니다. [WARN] 항목은 해당 기능만 제한됩니다.")
    return 0


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    command = {"start": start, "check": check}[argv[0]]
    try:
        return command(argv[1:])
    except KeyboardInterrupt:
        print("\nRapidTriage를 종료했습니다.")
        return 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
        if code:
            fail(f"RapidTriage가 오류 코드 {code}로 끝났습니다.", f"위에 나온 내용을 확인하고 {CHECK_HINT}")
        return code
    except ImportError as exc:
        traceback.print_exc()
        return fail(f"프로그램 파일을 불러오지 못했습니다: {exc}", EXTRACT_AGAIN)
    except Exception as exc:
        traceback.print_exc()
        return fail(f"예상하지 못한 오류로 끝났습니다: {exc}", f"{CHECK_HINT} 문의할 때는 이 창의 내용을 함께 보내 주세요.")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
