from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from client.client import Client
from helper.helper import ClientRequestHelper
from helper.log_model import ClientRequest, ViewChangeInfo, NewViewPayload
from server.leader import Leader
from server.node import Node
from server.backups import Backup

@dataclass
class ViewState:
    def __init__(self, view: int, total_nodes: int) -> None:
        self.view = view
        self.total_nodes = total_nodes

    def current_leader_id(self) -> int:
        r = self.view % self.total_nodes
        return r if r != 0 else self.total_nodes

class LinearPBFT:
    def __init__(self, nodes: Dict[int, Node], clients: Dict[int, Client]) -> None:
        self.leader: Leader | None = None
        self.backups: Dict[int, Backup] = {}
        self.nodes: Dict[int, Node] = dict(nodes)
        self.n = len(self.nodes)
        self.f = (self.n - 1) // 3
        self.view_num = 0
        self.clients = clients
        self._new_view_msgs: dict[int, NewViewPayload] = {}
        self._client_locks: Dict[int, threading.Lock] = {
            client_id: threading.Lock() for client_id in self.clients
        }

        self.init_leader()
    
    def init_leader(self):
        self.generate_view_number()
        self.generate_leader()

    def get_leader(self) -> Leader:
        return self.leader

    def generate_leader(self):
        leader_id = ViewState(self.view_num, self.n).current_leader_id()
        leader_node = self.nodes.get(leader_id)
        if leader_node is None:
            raise KeyError(f"Leader node id {leader_id} not found in system nodes.")
        previous_leader_logs = getattr(self.leader, "logs", None) if self.leader else None
        previous_backups = getattr(self, "backups", {})
        self.leader = Leader(leader_node, previous_leader_logs, self, self._new_view_msgs)
        self.backups = {
            node_id: Backup(node, getattr(previous_backups.get(node_id), "logs", None), self)
            for node_id, node in self.nodes.items()
            if node_id != leader_id
        }
    
    def generate_new_leader(
        self,
        node: Backup,
        nodeID: int,
        triggerNewView: bool,
        new_view_number: int,
        view_change: dict[int, dict[int, ViewChangeInfo]] | None = None,
    ) -> None:
        if new_view_number <= self.view_num:
            print(f"Rejecting leader promotion: new view {new_view_number} from {nodeID} is not ahead of current view {self.view_num}.")
            return
        candidate = self.nodes.get(node.node_id)
        if candidate is None:
            raise KeyError(f"Cannot promote unknown node {node.node_id} to leader.")
        if self.leader and node.node_id == self.leader.node_id:
            return

        self.view_num = new_view_number

        self.leader = Leader(candidate, getattr(node, "logs", None), self, self._new_view_msgs)
        previous_backups = getattr(self, "backups", {})
        self.backups = {}
        for node_id, node_obj in self.nodes.items():
            if node_id == self.leader.node_id:
                continue
            existing_logs = getattr(previous_backups.get(node_id), "logs", None)
            self.backups[node_id] = Backup(node_obj, existing_logs, self)
        
        if triggerNewView:
            for backup in self.backups.values():
                backup.start_new_view_wait(new_view_number)
            self.leader.trigger_new_view_by_leader(new_view_number, view_change or {})

    def update_nodes_status(self, nodes: Dict[int, Node]):
        self.nodes = dict(nodes)
        if self.leader and self.leader.node_id in self.nodes:
            leader_state = self.nodes[self.leader.node_id]
            self.leader.is_active = leader_state.is_active

        for node_id, node in self.nodes.items():
            if self.leader and node_id == self.leader.node_id:
                continue
            backup = self.backups.get(node_id)
            if backup:
                backup.is_active = node.is_active

    def get_all_nodes(self) -> Dict[int, Node]:
        return self.nodes

    def generate_view_number(self):
        self.view_num += 1
    
    def get_backups(self) -> Dict[int, Backup]:
        return self.backups
    
    def quorum_size(self):
        return self.n - self.f
    
    def get_view_number(self):
        return self.view_num

    def get_client_endpoint(self, client_id: int) -> Optional[Tuple[str, int]]:
        client = self.clients.get(client_id)
        if client is None:
            return None
        return ("127.0.0.1", client.get_client_port())
    
    def get_node(self, node_id: int) -> Optional[Node]:
        return self.nodes.get(node_id)

    def _process_request_with_lock(
        self,
        lock: threading.Lock,
        sender: Client,
        receiver: Client | None,
        amount: int,
        read_only: bool,
    ) -> None:
        with lock:
            self.process(sender, receiver, amount, read_only)

    def dispatch_requests_parallel(self, session_req_list: list[tuple[str, ...]]) -> None:
        dispatch_items: list[tuple[tuple[str, ...], Client, Client | None, int, bool]] = []

        for request in session_req_list:
            if len(request) == 1:
                sender_label = request[0]
                receiver_client = None
                amount = 0
                read_only = True
            elif len(request) == 3:
                sender_label, receiver_label, amount = request
                receiver_client = self.clients[
                    ClientRequestHelper.client_str_to_int(receiver_label)
                ]
                read_only = False
            else:
                print(f"Unsupported request format: {request!r}")
                continue

            sender_client = self.clients[
                ClientRequestHelper.client_str_to_int(sender_label)
            ]
            dispatch_items.append(
                (request, sender_client, receiver_client, amount, read_only)
            )

        if not dispatch_items:
            return

        print(
            f"  Dispatch: {len(dispatch_items)} client requests."
        )

        # Process requests sequentially instead of in parallel
        for request_info in dispatch_items:
            raw_request, sender, receiver, amount, read_only = request_info
            lock = self._client_locks[sender.client_id]
            print(
                f"    Dispatching request {raw_request} from client {sender.client_id}"
            )
            try:
                self._process_request_with_lock(
                    lock,
                    sender,
                    receiver,
                    amount,
                    read_only,
                )
            except Exception as exc:
                print(f"Request {raw_request!r} failed with error: {exc}")

    def process(self, sender: Client, reciver: Client | None, amt: int, readOnly: bool = False):
        if not self.leader:
            return

        req: ClientRequest = sender.generate_client_req(reciver, amt, readOnly)
        if readOnly:
            all_nodes: list[Node] = [self.leader]
            all_nodes.extend(self.backups.values())
            sender.send_req_to_all(all_nodes, req, self)
        else:
            sender.send_req_to_leader(self.leader, req, self)
    
