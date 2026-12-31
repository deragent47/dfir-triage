import socket
import threading
import webbrowser

import uvicorn

HOST = "127.0.0.1"
DEFAULT_PORT = 8000


def find_available_port(
    host: str = "127.0.0.1",
    preferred_ports: tuple[int, ...] = (8000, 8080, 8765, 8888),
    scan_range: range = range(8001, 8100),
) -> int:
    """Return the first TCP port on *host* that binds cleanly.

    Tests *preferred_ports* in order, then scans *scan_range* (skipping any
    already tested ports), catching ``OSError`` (including Windows
    ``WinError 10013`` for reserved port ranges and ``WinError 10048`` for
    ports already in use). Falls back to an OS-assigned ephemeral port if all
    candidates fail.
    """
    seen: set[int] = set()
    candidates: list[int] = []
    for port in (*preferred_ports, *scan_range):
        if port not in seen:
            seen.add(port)
            candidates.append(port)

    for port in candidates:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind((host, port))
                return port
        except OSError:
            continue

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((host, 0))
            return int(sock.getsockname()[1])
    except OSError:
        return 0


def _open_browser(url: str) -> None:
    webbrowser.open(url)


def main() -> None:
    port = find_available_port(host=HOST)
    url = f"http://{HOST}:{port}"

    if port != DEFAULT_PORT:
        print(
            f"Port {DEFAULT_PORT} is unavailable or reserved; "
            f"falling back to port {port}."
        )
    print(f"Starting Windows DFIR Triage on {url}")

    timer = threading.Timer(1.0, _open_browser, args=(url,))
    timer.daemon = True
    timer.start()
    uvicorn.run("backend.main:app", host=HOST, port=port, reload=False)


if __name__ == "__main__":
    main()
