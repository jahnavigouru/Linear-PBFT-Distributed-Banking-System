from __future__ import annotations

import json
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Dict, Iterable, List, Optional
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric import rsa
from xmlrpc.client import Fault, ProtocolError, ServerProxy
import time

from helper.helper import ClientRequestHelper, ClientReplyHelper, PrintClientReply
from helper.log_model import ClientReply, ClientRequest, RequestType
from server.backups import Backup
from server.leader import Leader
from server.node import Node
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from socketserver import ThreadingMixIn
from xmlrpc.server import SimpleXMLRPCServer

if TYPE_CHECKING:
    from linear_pbft import LinearPBFT

class ThreadedXMLRPCServer(ThreadingMixIn, SimpleXMLRPCServer):
    allow_reuse_address = True
    daemon_threads = True

class Client:
    MAX_RETRY_ATTEMPTS = 3
    def __init__(self, client_id: int, port_number: int) -> None:
        self.client_id = client_id
        self.port_number = port_number
        self.__private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.__private_key.public_key()
        self._server: ThreadedXMLRPCServer | None = None
        self._server_thread: threading.Thread | None = None
        self._host: str = "127.0.0.1"
        self.running: bool = False
        self.linear_pbft: Optional[LinearPBFT] = None
        self.requests: Dict[float, List[ClientReply]] = {}
        self._request_timeout: float = 5.0
        self._response_event: Optional[threading.Event] = None
        self._timer_lock = threading.Lock()
        self._current_request_timestamp: Optional[float] = None
        self._current_request_view: Optional[int] = None
        self._timeout_reached: bool = False
        self._timeout_processed: bool = False
        self._quorum_achieved: bool = False
        self._execution_timer_start: Optional[float] = None
        self._result_reported: bool = False
        self._current_request: Optional[ClientRequest] = None
        self._retry_attempts: int = 0

    def initialize_on_nodes(self, nodes: Iterable[Node], balance: int | None = None) -> None:
        for node in nodes:
            node.set_client_balance(self.client_id, balance)

    def reset_state(self) -> None:
        with self._timer_lock:
            if self._response_event is not None:
                self._response_event.set()
            self._response_event = None
            self.requests.clear()
            self._current_request_timestamp = None
            self._current_request_view = None
            self._timeout_reached = False
            self._timeout_processed = False
            self._quorum_achieved = False
            self._execution_timer_start = None
            self._result_reported = False
            self._current_request = None
            self._retry_attempts = 0
        self.linear_pbft = None

    def get_client_port(self):
        return self.port_number
    
    def get_client_id(self):
        return self.client_id

    def start_server(self, host: str = "127.0.0.1") -> None:
        if self.running:
            raise RuntimeError("Client RPC server already running.")

        self._host = host
        port = self.port_number

        try:
            if not self._is_port_available(host, port):
                port = self._find_available_port(host, port)
                self.port_number = port

            server = ThreadedXMLRPCServer(
                (host, port),
                allow_none=True,
                logRequests=False,
            )
            server.register_introspection_functions()
            server.register_function(self.shutdown, "shutdown")
            server.register_function(self.receive_reply, "receive_reply")

            self._server = server
            self.running = True

            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            self._server_thread = server_thread

            print(f"Client {self.client_id} RPC server started on {host}:{port}")
        except Exception as exc:
            print(f"Error starting RPC server for Client {self.client_id}: {exc}")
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
        print(f"Client {self.client_id} RPC server stopped.")

    def shutdown(self) -> bool:
        self.stop_server()
        return True

    def _is_port_available(self, host: str, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
            except OSError:
                return False
        return True

    def _find_available_port(self, host: str, starting_port: int, search_limit: int = 100) -> int:
        for offset in range(1, search_limit + 1):
            candidate = starting_port + offset
            if self._is_port_available(host, candidate):
                print(f"Client {self.client_id} using alternative port {candidate}")
                return candidate
        raise RuntimeError(f"Could not find available port for client {self.client_id} within range.")

    def _evaluate_replies(self, timestamp: float) -> None:
        with self._timer_lock:
            if self._timeout_processed:
                return
            expected_view = self.linear_pbft.get_view_number()
            expected_timestamp = self._current_request_timestamp
            replies = list(self.requests.get(timestamp, []))
        if not replies:
            readable_ts = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
            # print(
            #     f"* Client {self.client_id} has no replies to evaluate for request at {readable_ts}."
            # )
            return

        # Determine if this is a read-only request
        request = self._current_request
        is_read_only = request is not None and "balance(" in request.operation
        
        # Set quorum based on request type: quorum_size for read-only, 3 for write requests
        quorum = None
        if self.linear_pbft is not None:
            if is_read_only:
                quorum = self.linear_pbft.quorum_size()
            else:
                quorum = 3
        if quorum is None:
            # print(
            #     f"* Client {self.client_id} cannot evaluate replies: quorum size unknown."
            # )
            return

        readable_ts = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
        # print(
        #     f"* Client {self.client_id} evaluating {len(replies)} replies for request at {readable_ts} "
        #     f"* (expected view={expected_view}, quorum={quorum})."
        # )

        result_counts: Dict[tuple[str, Optional[int]], int] = {}
        result_nodes: Dict[tuple[str, Optional[int]], set[int]] = {}
        quorum_reply: Optional[ClientReply] = None
        quorum_key: Optional[tuple[str, Optional[int]]] = None
        invalid_replies = 0
        for reply in replies:
            if not self._is_reply_valid(reply, expected_view, expected_timestamp):
                invalid_replies += 1
                continue
            key = (reply.result.value, reply.value)
            node_set = result_nodes.setdefault(key, set())
            node_set.add(reply.nodeID)
            result_counts[key] = len(node_set)
            if result_counts[key] >= quorum:
                quorum_reply = reply
                quorum_key = key
                break

        if invalid_replies:
            # print(
            #     f"* Client {self.client_id} ignored {invalid_replies} invalid replies for timestamp {timestamp:.6f}."
            # )
            pass

        if quorum_reply is None or quorum_key is None:
            # print(
            #     f"* Client {self.client_id} did not reach quorum for timestamp {timestamp:.6f}; "
            #     f"* current tallies: {result_counts}"
            # )
            return

        with self._timer_lock:
            if self._timeout_processed or self._result_reported:
                return
            self._result_reported = True

        matching_count = result_counts[quorum_key]
        balance_info = ""
        if quorum_reply.value is not None:
            balance_info = f"balance={quorum_reply.value} "
        self._complete_execution_timer("quorum reached", mark_quorum=True)
        readable_ts = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
        # print(
        #     f"* Client {self.client_id} at {readable_ts} - Result: {balance_info}"
        #     f"* received replies from {matching_count} replicas (quorum={quorum}) for request"
        # )
        operation_label = "read-only request"
        request = self._current_request
        if request is None or "balance(" not in request.operation:
            operation_label = "request"
            value_suffix = ""
        else:
            value_suffix = f" (balance={quorum_reply.value})"
        quorum_nodes = sorted(result_nodes.get(quorum_key, set()))
        quorum_nodes_desc = ""
        if quorum_nodes:
            quorum_nodes_desc = f" Nodes in quorum: {', '.join(str(node_id) for node_id in quorum_nodes)}."
        print(
            f"🚀 Client {self.client_id} successfully reached quorum for {operation_label} "
            f"and validated the reply{value_suffix}.{quorum_nodes_desc}"
        )
        self._finalize_request(timestamp)

    def _finalize_request(self, timestamp: float) -> None:
        wait_event: Optional[threading.Event] = None
        was_timeout = False
        with self._timer_lock:
            if self._timeout_processed:
                return
            self._timeout_processed = True
            self.requests.pop(timestamp, None)
            self._current_request_timestamp = None
            self._current_request_view = None
            was_timeout = self._timeout_reached
            self._timeout_reached = False
            self._quorum_achieved = False
            self._execution_timer_start = None
            self._result_reported = False
            self._current_request = None
            self._retry_attempts = 0
            wait_event = self._response_event
            self._response_event = None
        stage = "timeout" if was_timeout else "completion"
        # print(f"Client {self.client_id} finalized request {timestamp:.6f} ({stage}).")
        if wait_event is not None:
            wait_event.set()

    def _complete_execution_timer(self, reason: str, mark_quorum: bool = False) -> Optional[float]:
        should_retry = False
        retries_used = 0
        with self._timer_lock:
            if mark_quorum:
                self._quorum_achieved = True
            if self._execution_timer_start is None:
                return None
            should_retry = not self._quorum_achieved
            elapsed = time.time() - self._execution_timer_start
            self._execution_timer_start = None
            retries_used = self._retry_attempts
        # print(
        #     f"Client {self.client_id} stopped execution timer ({reason}) after {elapsed:.3f}s"
        # )
        if should_retry:
            if retries_used >= self.MAX_RETRY_ATTEMPTS:
                # print(
                #     f"Client {self.client_id} retry limit ({self.MAX_RETRY_ATTEMPTS}) reached; skipping further retries."
                # )
                pass
            else:
                time.sleep(5)
                # print(f"Client {self.client_id} will retry request by contacting all replicas (no quorum).")
                self._broadcast_retry_request()
        return elapsed

    def _broadcast_retry_request(self) -> None:
        request = self._current_request
        pbft = self.linear_pbft
        if request is None or pbft is None:
            print(
                f"Client {self.client_id} retry skipped: missing {'request' if request is None else 'PBFT'} context."
            )
            return
        with self._timer_lock:
            if self._quorum_achieved or self._result_reported:
                print(
                    f"Client {self.client_id} retry skipped: quorum already achieved for timestamp {request.timeStamp:.6f}."
                )
                return

        leader = pbft.get_leader()
        backups = pbft.get_backups()

        target_nodes: list[Node] = []
        if leader is not None:
            target_nodes.append(leader)
        target_nodes.extend(backups.values())

        if not target_nodes:
            print(f"Client {self.client_id} retry skipped: no replicas available.")
            return

        with self._timer_lock:
            self._retry_attempts += 1
            attempt_no = self._retry_attempts
            self._execution_timer_start = time.time()
            timer_info = self._execution_timer_start
        retry_payload_json = ClientRequestHelper.client_request_to_json(request)
        readable_time = datetime.fromtimestamp(timer_info).strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"Client {self.client_id} retry attempt {attempt_no}/{self.MAX_RETRY_ATTEMPTS} "
            f"starting at {readable_time}."
        )
        # print(
        #     f"Client {self.client_id} restarted execution timer for retry at {readable_time} "
        #     f"(timeout={self._request_timeout:.2f}s)"
        # )
        # print(
        #     f"Client {self.client_id} broadcasting retry request to {len(target_nodes)} replicas."
        # )

        def send_retry(node: Node) -> bool:
            endpoint = f"http://{node._host}:{node.port_number}"
            payload = json.loads(retry_payload_json)
            try:
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    if isinstance(node, Leader):
                        proxy.handle_client_retry(self.client_id, payload)
                    else:
                        proxy.handle_client_retry(payload)
                # print(f"Client {self.client_id} retry RPC succeeded for Node {node.node_id}.")
                return True
            except (Fault, ProtocolError, OSError) as exc:
                role = "Leader" if isinstance(node, Leader) else "Backup"
                # print(
                #     f"Client {self.client_id} retry RPC failed for {role} {node.node_id}: {exc}"
                # )
                return False

        max_workers = max(1, len(target_nodes))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_map = {
                executor.submit(send_retry, node): node.node_id for node in target_nodes
            }
            for future in as_completed(future_map):
                try:
                    future.result()
                except Exception as exc:
                    node_id = future_map[future]
                    print(
                        f"Client {self.client_id} retry RPC raised unexpected error for Node {node_id}: {exc}"
                    )

    def _is_reply_valid(
        self,
        reply: ClientReply,
        expected_view: Optional[int],
        expected_timestamp: Optional[float],
    ) -> bool:
        if expected_view is None or expected_timestamp is None:
            return False
        if reply.view != expected_view or reply.timeStamp != expected_timestamp:
            return False
        if reply.clientID != self.client_id:
            return False
        if self.linear_pbft is None:
            return False
        node = self.linear_pbft.get_node(reply.nodeID)
        if node is None:
            return False

        message = {
            "type": RequestType.REPLY.value,
            "view": reply.view,
            "timeStamp": reply.timeStamp,
            "clientID": reply.clientID,
            "nodeID": reply.nodeID,
            "result": reply.result.value,
        }
        if reply.value is not None:
            message["value"] = reply.value
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        try:
            node.public_key.verify(
                reply.signature,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        except Exception:
            return False
        return True

    def generate_client_req(self, receiver_client: Client, amt: int, readOnly: bool) -> ClientRequest:
        # <REQUEST, o, t, c>σc
        if readOnly:
            operation = f"balance({ClientRequestHelper.client_int_to_str(self.client_id)})"
        else:
            operation = f"transfer({amt}, {ClientRequestHelper.client_int_to_str(self.client_id)}, {ClientRequestHelper.client_int_to_str(receiver_client.client_id)})"
        
        timestamp = time.time()
        sender_id = self.client_id

        message = {
            "type": RequestType.REQUEST.value,
            "operation": operation,
            "timestamp": timestamp,
            "client_id": sender_id,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        
        #σc​=Signprivc​​(H(REQUEST∣∣o∣∣t∣∣c))
        sign_c = self.__private_key.sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        return ClientRequest(
            type=RequestType.REQUEST,
            operation=operation,
            timeStamp=timestamp,
            senderID=sender_id,
            signature=sign_c,
        )
    
    def send_req_to_leader(
        self,
        leader: Leader,
        request: ClientRequest,
        pbft: LinearPBFT | None = None,
    ) -> bool:
        return self.send_req_to_all([leader], request, pbft)

    def send_req_to_all(
        self,
        all_nodes: Iterable[Node],
        request: ClientRequest,
        pbft: LinearPBFT | None = None,
    ) -> bool:
        req_json = ClientRequestHelper.client_request_to_json(request)
        payload = json.loads(req_json)
        target_nodes = list(all_nodes)
        if not target_nodes:
            raise ValueError("No nodes provided for dispatch.")

        if pbft is not None:
            self.linear_pbft = pbft

        current_view: Optional[int] = None
        if self.linear_pbft is not None:
            current_view = self.linear_pbft.get_view_number()

        wait_event = threading.Event()
        execution_start = time.time()
        with self._timer_lock:
            self.requests[request.timeStamp] = []
            self._response_event = wait_event
            self._current_request_timestamp = request.timeStamp
            self._current_request_view = current_view
            self._timeout_reached = False
            self._timeout_processed = False
            self._quorum_achieved = False
            self._execution_timer_start = execution_start
            self._result_reported = False
            self._current_request = request
            self._retry_attempts = 0
        readable_ts = datetime.fromtimestamp(request.timeStamp).strftime("%Y-%m-%d %H:%M:%S")
        # print(
        #     f"Client {self.client_id} sending request at timestamp "
        #     f"({readable_ts}) - starting execution timer (timeout={self._request_timeout:.2f}s)"
        # )

        def send_to_node(node: Node) -> bool:
            endpoint = f"http://{node._host}:{node.port_number}"
            method_name = "handle_client_req"
            if isinstance(node, Backup):
                method_name = "handle_client_read_only_req"
            try:
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    getattr(proxy, method_name)(self.client_id, payload)
                return True
            except (Fault, ProtocolError, OSError) as rpc_error:
                # print(f"RPC error contacting Node {node.node_id}: {rpc_error}")
                return False

        responses: Dict[int, bool] = {}
        # Send requests sequentially instead of in parallel
        for node in target_nodes:
            try:
                responses[node.node_id] = send_to_node(node)
            except Exception as exc:
                print(f"Unexpected error contacting Node {node.node_id}: {exc}")
                responses[node.node_id] = False

        completed = wait_event.wait(self._request_timeout)
        if not completed:
            with self._timer_lock:
                already_finalized = self._timeout_processed
                if not already_finalized:
                    self._timeout_reached = True
            if not already_finalized:
                self._complete_execution_timer("execution timeout")
                self._finalize_request(request.timeStamp)

        with self._timer_lock:
            if self._response_event is wait_event:
                self._response_event = None
        return any(responses.values())

    def receive_reply(self, payload: dict) -> bool:
        reply: ClientReply = ClientReplyHelper.from_dict(payload)
        with self._timer_lock:
            if reply.timeStamp not in self.requests:
                return True
            stored_replies = self.requests[reply.timeStamp]
            stored_replies.append(reply)
            processed = self._timeout_processed
        if not processed:
            self._evaluate_replies(reply.timeStamp)
        return True
