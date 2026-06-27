import socket


def _pick_port(candidates: tuple[int, ...] = (8000, 8080, 8765, 8888, 9000)) -> int:
    for port in candidates:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


if __name__ == "__main__":
    import uvicorn

    host = "127.0.0.1"
    port = _pick_port()

    print(f"\n  Batch Encryption File System")
    print(f"  Mo trinh duyet: http://{host}:{port}\n")

    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        reload=True,
    )
