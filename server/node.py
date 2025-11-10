from __future__ import annotations

import socket
import threading
from typing import Dict

from cryptography.hazmat.primitives.asymmetric import rsa
from socketserver import ThreadingMixIn
from xmlrpc.server import SimpleXMLRPCServer
from helper.helper import PrintLog, PrintDB, PrintView
from helper.log_model import LogEntry

class ThreadedXMLRPCServer(ThreadingMixIn, SimpleXMLRPCServer):
    allow_reuse_address = True
    daemon_threads = True

class Node:
    DEFAULT_BALANCE = 10
    PORT_SEARCH_LIMIT = 100

    def __init__(self, node_id: int, port_number: int) -> None:
        self.node_id = node_id
        self.port_number = port_number
        self.database: Dict[int, int] = {}
        self._server: ThreadedXMLRPCServer | None = None
        self._server_thread: threading.Thread | None = None
        self._host: str = "127.0.0.1"
        self.running: bool = False
        self.is_active: bool = False
        self.crash: bool = False
        self.timing: bool = False
        self.in_dark_on: list[int] = []
        self.sign: bool = False
        self.equivocation_nodes: list[int] = []
        self.view_change_in_progress: bool = False
        self.__private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.__private_key.public_key()

    def start_server(self, host: str = "127.0.0.1") -> None:
        if self.running:
            raise RuntimeError("Server already running for this node.")

        self._host = host
        port = self.port_number

        try:
            if not self._is_port_available(host, port):
                print(f"Port {port} is already in use. Attempting to find alternative...")
                port = self._find_available_port(host, port)
                self.port_number = port
                print(f"Using alternative port {port}")

            server = ThreadedXMLRPCServer(
                (host, port),
                allow_none=True,
                logRequests=False,
            )
            server.register_introspection_functions()
            server.register_function(self.get_client_balance, "get_client_balance")
            server.register_function(self.shutdown, "shutdown")

            self._server = server
            self.running = True

            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            self._server_thread = server_thread

            print(f"Node {self.node_id} started on {host}:{port}")
        except Exception as exc:
            print(f"Error starting server for Node {self.node_id}: {exc}")
            self.running = False
            self._server = None
            self._server_thread = None
            raise

    def stop_server(self) -> None:
        if not self._server:
            return

        self._server.shutdown()
        self._server.server_close()
        if self._server_thread is not None:
            self._server_thread.join(timeout=1)

        self._server = None
        self._server_thread = None
        self.running = False

    def shutdown(self) -> bool:
        self.stop_server()
        print(f"Node {self.node_id} shut down.")
        return True
    
    def set_client_balance(self, client_id: int, amount: int | None = None) -> None:
        if amount is None:
            amount = self.DEFAULT_BALANCE
        self.database[client_id] = amount

    def get_client_balance(self, client_id: int) -> int | None:
        return self.database.get(int(client_id))

    def _is_port_available(self, host: str, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
            except OSError:
                return False
        return True

    def _find_available_port(self, host: str, starting_port: int) -> int:
        for offset in range(1, self.PORT_SEARCH_LIMIT + 1):
            candidate = starting_port + offset
            if self._is_port_available(host, candidate):
                return candidate
        raise RuntimeError(f"Could not find available port for node {self.node_id} within range.")
    
    def get_private_key(self):
        return self.__private_key

    def reset_state(self) -> None:
        self.database.clear()
        self.is_active = False
        self.crash = False
        self.timing = False
        self.in_dark = False
        self.in_dark_on = []
        self.sign = False
        self.equivocation_nodes = []
        self.view_change_in_progress = False

        logs = getattr(self, "logs", None)
        if isinstance(logs, dict):
            logs.clear()
        elif logs is not None and hasattr(logs, "clear"):
            logs.clear()
        elif logs is not None:
            self.logs = {}

        for attr_name in ("prepared_votes", "commit_votes"):
            attr = getattr(self, attr_name, None)
            if isinstance(attr, dict):
                attr.clear()
            elif attr is not None:
                setattr(self, attr_name, {})

        for cert_attr in ("prepare_cert", "commit_cert"):
            if hasattr(self, cert_attr):
                setattr(self, cert_attr, None)

    def PrintLog(self, entries: list[LogEntry]) -> None:
        PrintLog(self.node_id, entries)

    def PrintDB(self) -> None:
        PrintDB(self.node_id, self.database)
    
    def PrintView(self) -> None:
        history = getattr(self, "new_view_msgs", None)
        PrintView(self.node_id, history or {})
    
    def PrintStatus(self, log: "LogEntry") -> None:
        from helper.helper import PrintStatus
        PrintStatus(self.node_id, log)

    def _apply_sign_attack(self, message_bytes: bytes) -> bytes:
        if self.sign:
            return b"tampered:" + message_bytes
        return message_bytes
