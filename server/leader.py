from __future__ import annotations

import hashlib
import json
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, TYPE_CHECKING, Set
from datetime import datetime

from helper.helper import (
    BackupPayloadHelper,
    ClientReplyHelper,
    ClientRequestHelper,
    LeaderCERTHelper,
    LeaderPayloadHelper,
    NewViewHelper,
    should_advance_status,
    ViewChangeHelper,
    parse_transfer_operation,
)
from helper.log_model import (
    AggregatedSignatures,
    BackupPayload,
    ClientReply,
    ClientRequest,
    LeaderCERT,
    LeaderPayload,
    LogEntry,
    LogStatus,
    Message,
    NewViewPayload,
    PrepareData,
    ReplyStatus,
    RequestInfo,
    RequestType,
    ViewChangeInfo,
    ViewChangePreparedMsg,
)
from server.node import Node

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from xmlrpc.client import Fault, ProtocolError, ServerProxy

if TYPE_CHECKING:
    from client.client import Client
    from linear_pbft import LinearPBFT

class Leader(Node):
    def __init__(
        self,
        node: Node,
        logs: Dict[int, LogEntry] | None,
        linear_pbft: "LinearPBFT",
        new_view_msgs: dict[int, NewViewPayload] | None = None,
    ) -> None:
        # Adopt the underlying node state so Leader can access the running server.
        self.__dict__ = node.__dict__
        self.linear_pbft = linear_pbft
        self.logs = dict(logs) if logs is not None else {}
        self.prepared_votes: Dict[int, Dict[int, bytes]] = {}
        self.prepare_cert: AggregatedSignatures | None = None
        self.commit_votes: Dict[int, Dict[int, bytes]] = {}
        self.commit_cert: AggregatedSignatures | None = None
        self._lock = threading.Lock()
        self._execution_timers: Dict[int, float] = {}
        self._execution_timer_handles: Dict[int, threading.Timer] = {}
        self._execution_timeout: float = 4.0
        self._ta: float = 0.2  #200ms
        self._view_change_votes: dict[int, dict[int, ViewChangeInfo]] = {}
        self.proposed_view_number: int | None = None
        self._view_change_timer: threading.Timer | None = None
        self._view_change_timer_view: int | None = None
        self._view_change_timeout: float = 5.0
        self._view_change_quorum_reached: bool = False
        self._view_change_quorum_view: int | None = None
        self.new_view_in_progress: bool = False
        self.new_view_msgs: dict[int, NewViewPayload] = new_view_msgs if new_view_msgs is not None else {}

        if self._server:
            self._server.register_function(self.handle_client_req, "handle_client_req")
            self._server.register_function(self.handle_client_retry, "handle_client_retry")
            self._server.register_function(self.receive_prepare, "receive_prepare")
            self._server.register_function(self.receive_commit, "receive_commit")
            self._server.register_function(self.receive_view_change, "receive_view_change")

    @staticmethod
    def _advance_entry_status(entry: LogEntry, new_status: LogStatus) -> bool:
        if should_advance_status(entry.status, new_status):
            entry.status = new_status
            return True
        return False
    
    def _ensure_node_active(self, node: Node | None = None) -> None:
        subject = node if node is not None else self
        if not subject.is_active:
            raise ConnectionResetError("Simulated network drop")

    def _record_new_view_payload(self, payload: NewViewPayload) -> None:
        with self._lock:
            self.new_view_msgs[payload.view] = payload
    
    def timing_attack(self) -> None:
        """simulate timing attack by delaying outgoing RPCs to backups"""
        if self.timing:
            # print(f"Leader {self.node_id} delaying backup RPC by {self._ta:.3f}s (timing attack)")
            time.sleep(self._ta)
        
    def get_logs(self)-> Dict[int, LogEntry]:
        return self.logs

    def get_view_number(self):
        return self.linear_pbft.get_view_number()
    
    def get_clients(self) -> Dict[int, "Client"]:
        return self.linear_pbft.clients

    def get_backups(self) -> Dict[int, Node]:
        return self.linear_pbft.get_backups()

    def _filter_dark_nodes(self, nodes: Dict[int, Node]) -> Dict[int, Node]:
        if not self.in_dark_on:
            return nodes
        dark_set = set(self.in_dark_on)
        if not dark_set:
            return nodes
        filtered = {node_id: node for node_id, node in nodes.items() if node_id not in dark_set}
        skipped = sorted(set(nodes) - set(filtered))
        if skipped:
            # print(f"Leader {self.node_id} dark mode: suppressing RPC to nodes {skipped}")
            pass
        return filtered
    
    def _find_client_log_entry(self, client_id: int, timestamp: float) -> LogEntry | None:
        with self._lock:
            for log in self.logs.values():
                req = log.clientReq
                if req is None:
                    continue
                if req.senderID == client_id and req.timeStamp == timestamp:
                    return log
        return None
    
    def quorum_size(self) -> int:
        return self.linear_pbft.quorum_size()

    def _should_block_for_new_view(self, source: str) -> bool:
        if self.new_view_in_progress:
            print(f"Leader {self.node_id} ignoring {source} while NEW-VIEW is in progress.")
            return True
        return False
    
    def validate_client_req(self, c: "Client", cReq: ClientRequest):
        #Verify(pubc​,H(REQUEST∣o∣t∣c),σc​)
        message = {
            "type": cReq.type.value,
            "operation": cReq.operation,
            "timestamp": cReq.timeStamp,
            "client_id": cReq.senderID
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        
        c_public_key = c.public_key
        signature_field = cReq.signature
        if isinstance(signature_field, bytes):
            signature_bytes = signature_field
        elif isinstance(signature_field, str):
            try:
                signature_bytes = bytes.fromhex(signature_field)
            except ValueError:
                signature_bytes = signature_field.encode("utf-8")
        else:
            signature_bytes = bytes(signature_field)
        try:
            c_public_key.verify(
                signature_bytes,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            # print(f"🔒✅ Leader {self.node_id} - Client request signature verified successfully.")
            return True

        except Exception as e:
            print(f"🔓⚠️ Leader {self.node_id} - Invalid client signature:", e)
            return False
    
    def generate_pre_prepare_msg(self, cReq: ClientRequest, seq: int) -> LeaderPayload:
        # ⟨PRE-PREPARE, v, n, d, m⟩σp; d = H(m); m = serialized client request
        v = self.get_view_number()
        n = seq
        m = cReq
        request_json = ClientRequestHelper.client_request_to_json(cReq)
        request_bytes = request_json.encode("utf-8")
        digest = hashlib.sha256(request_bytes).hexdigest()

        # σp​=Signprivp​​(H(PRE-PREPARE∥v∥n∥d∥H(m)))
        message = {
            "type": RequestType.PREPREPARE.value,
            "view": v,
            "sequence": n,
            "digest": digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)

        leader_signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return LeaderPayload(
            type=RequestType.PREPREPARE,
            leaderID=self.node_id,
            view=v,
            seq=n,
            digest=digest,
            clientReq=m,
            signature=leader_signature,
        )
    
    
    def _start_execution_timer(self, seq: int) -> None:
        with self._lock:
            if seq in self._execution_timer_handles:
                print(
                    f"Leader {self.node_id} already has execution timer running for seq={seq}; skipping restart."
                )
                return
            start_time = time.time()
            timer = threading.Timer(
                self._execution_timeout,
                self._handle_execution_timeout,
                args=(seq,),
            )
            self._execution_timers[seq] = start_time
            self._execution_timer_handles[seq] = timer
            timer.start()
        readable_ts = datetime.fromtimestamp(start_time).strftime("%Y-%m-%d %H:%M:%S")
        # print(
        #     f"Leader {self.node_id} started execution timer for seq={seq} "
        #     f"(timeout={self._execution_timeout:.1f}s) at ({readable_ts})"
        # )

    def _stop_execution_timer(self, seq: int, reason: str) -> None:
        timer: threading.Timer | None = None
        start_time: float | None = None
        with self._lock:
            start_time = self._execution_timers.pop(seq, None)
            timer = self._execution_timer_handles.pop(seq, None)
        if timer is None and start_time is None:
            return
        if timer is not None:
            timer.cancel()
        elapsed = time.time() - start_time if start_time is not None else None
        if elapsed is not None:
            # print(
            #     f"Leader {self.node_id} stopped execution timer for seq={seq} ({reason}) after {elapsed:.3f}s"
            # )
            pass
        else:
            # print(
            #     f"Leader {self.node_id} stopped execution timer for seq={seq} ({reason})."
            # )
            pass
    
    def _create_view_change_msg(self) -> ViewChangeInfo:
        prepared_list: dict[int, ViewChangePreparedMsg] = {}
        for log in self.logs.values():
            if log.prepareCertificate is None:
                continue
            prepared_list[log.seq] = ViewChangePreparedMsg(
                preprepare=PrepareData(
                    view=log.view,
                    seq=log.seq,
                    digest=log.digest,
                    clientReq=log.clientReq,
                ),
                prepares=log.prepareCertificate,
            )
        
        new_view_num = self.get_view_number() + 1
        self.proposed_view_number = new_view_num
        message = {
            "type": RequestType.VIEWCHANGE.value,
            "view": new_view_num,
            "n": 0,
            "c": None,
            "P": ViewChangeHelper.prepared_list_to_dict(prepared_list),
            "replica_id": self.node_id,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)
        signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return ViewChangeInfo(
            type=RequestType.VIEWCHANGE,
            view=new_view_num,
            n=0,
            c=None,
            P=prepared_list,
            nodeID=self.node_id,
            signature=signature,
        )

    def _broadcast_view_change(self, message: ViewChangeInfo) -> None:
        payload = ViewChangeHelper.to_dict(message)
        backups = self.get_backups()
        def send(node_id: int, node: Node) -> None:
            endpoint = f"http://{node._host}:{node.port_number}"
            try:
                self.timing_attack()
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_view_change(payload)
            except (Fault, ProtocolError, OSError) as exc:
                print(f"Leader {self.node_id} failed to send VIEW-CHANGE to Node {node_id}: {exc}")

        with ThreadPoolExecutor(max_workers=max(1, len(backups))) as executor:
            futures = [executor.submit(send, node_id, node) for node_id, node in backups.items()]
            for future in futures:
                future.result()

    def _start_view_change_timer(self, view: int) -> None:
        if self._view_change_timer is not None:
            self._view_change_timer.cancel()
        self._view_change_timer_view = view
        timer = threading.Timer(
            self._view_change_timeout,
            self._handle_view_change_timer_expiry,
            args=(view,),
        )
        self._view_change_timer = timer
        timer.start()

    def _stop_view_change_timer(self, reason: str) -> None:
        timer = self._view_change_timer
        if timer is not None:
            timer.cancel()
        self._view_change_timer = None
        self._view_change_timer_view = None
        self.view_change_in_progress = False
        if reason:
            # print(f"Leader {self.node_id} stopped view change timer ({reason}).")
            pass

    def _handle_view_change_timer_expiry(self, view: int) -> None:
        if self._view_change_quorum_reached:
            # print(f"Leader {self.node_id} view change timer timeout: quorum already reached for view {view}.")
            pass
        else:
            # print(f"Leader {self.node_id} View change timer is stopping for view {view}.")
            pass
        self._view_change_timer = None
        self._view_change_timer_view = None

    def _trigger_view_change(self) -> None:
        with self._lock:
            if self.view_change_in_progress:
                print(f"Leader {self.node_id} view change already in progress; skipping new trigger.")
                return
            self.view_change_in_progress = True
        # print(f"Leader {self.node_id} trigger view change")
        self._view_change_quorum_reached = False
        self._view_change_quorum_view = None
        message = self._create_view_change_msg()
        view_votes = self._view_change_votes.get(message.view)
        if view_votes is None:
            view_votes = {}
            self._view_change_votes[message.view] = view_votes
        view_votes[message.nodeID] = message
        self._broadcast_view_change(message)
        self._start_view_change_timer(message.view)

    def validate_view_change_msg(self, req: ViewChangeInfo) -> bool:
        message = {
            "type": req.type.value,
            "view": req.view,
            "n": req.n,
            "c": req.c,
            "P": ViewChangeHelper.prepared_list_to_dict(req.P),
            "replica_id": req.nodeID,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        node = self.linear_pbft.get_node(req.nodeID)
        if node is None:
            return False
        try:
            node.public_key.verify(
                req.signature,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except Exception:
            return False

    def validate_view_change_num(self, req: ViewChangeInfo) -> bool:
        return req.view > self.get_view_number()

    def _handle_execution_timeout(self, seq: int) -> None:
        start_time: float | None = None
        with self._lock:
            start_time = self._execution_timers.pop(seq, None)
            self._execution_timer_handles.pop(seq, None)
        if start_time is None:
            return
        elapsed = time.time() - start_time
        with self._lock:
            log_entry = self.logs.get(seq)
            higher_seq_count = sum(1 for log_seq in self.logs if log_seq > seq)
            is_committed = log_entry is not None and log_entry.status == LogStatus.C
        status = log_entry.status.value if log_entry is not None else "MISSING"
        # print(
        #     f"Leader {self.node_id} execution timer expired for seq={seq} after {elapsed:.3f}s "
        #     f"(log status={status}, higher_seq_logs={higher_seq_count})"
        # )
        
        if ((not is_committed) or higher_seq_count == 0) and not self.view_change_in_progress:
            self._trigger_view_change()

    def handle_client_req(self, client_id: int, payload: dict) -> bool:
        self._ensure_node_active()
        client_req: ClientRequest = ClientRequestHelper.client_request_from_dict(payload)
        client = self.get_clients()[client_id]
        valid: bool = self.validate_client_req(client, client_req)
        if not valid:
            print("Leader received client request with invalid signature.")
            return False

        try:
            request_info = parse_transfer_operation(client_req.operation)
        except ValueError as exc:
            print(f"Leader {self.node_id} received malformed operation {client_req.operation!r}: {exc}")
            return False

        if request_info.read_only:
            with self._lock:
                balance = self.get_client_balance(request_info.sender) or 0
            if self.crash:
                return True
            reply = self._generate_read_only_reply(client_req, balance)
            self._send_reply_to_client(reply)
            return True

        if self._should_block_for_new_view("client request"):
            return False
        if self.view_change_in_progress:
            # print(f"Leader {self.node_id} ignoring client request during view change.")
            return False

        return self._process_write_request(client_req)

    def handle_client_retry(self, client_id: int, payload: dict) -> bool:
        self._ensure_node_active()
        if self._should_block_for_new_view("client retry"):
            return False
        if self.crash:
            return False

        client_req: ClientRequest = ClientRequestHelper.client_request_from_dict(payload)
        client = self.get_clients().get(client_id)
        if client is None:
            print(f"Leader {self.node_id} retry rejected: unknown client {client_id}.")
            return False
        if not self.validate_client_req(client, client_req):
            print(f"Leader {self.node_id} retry rejected: invalid client signature.")
            return False

        try:
            request_info = parse_transfer_operation(client_req.operation)
        except ValueError as exc:
            print(f"Leader {self.node_id} retry rejected: malformed operation {client_req.operation!r}: {exc}")
            return False

        if request_info.read_only:
            with self._lock:
                balance = self.get_client_balance(request_info.sender) or 0
            if self.crash:
                return True
            reply = self._generate_read_only_reply(client_req, balance)
            self._send_reply_to_client(reply)
            return True

        matching_log = self._find_client_log_entry(client_req.senderID, client_req.timeStamp)
        # if matching_log is None:
        #     print(
        #         f"Leader {self.node_id} retry: no existing log for client {client_req.senderID} "
        #         f"ts={client_req.timeStamp}."
        #     )
        # else:
        #     print(
        #         f"Leader {self.node_id} retry: found log seq={matching_log.seq} "
        #         f"status={matching_log.status.name} for client {client_req.senderID} ts={client_req.timeStamp}."
        #     )

        if matching_log is None and self.view_change_in_progress:
            print(f"Leader {self.node_id} retry ignored: view change in progress.")
            return False

        if matching_log is None:
            return self._process_write_request(client_req)

        if matching_log.status == LogStatus.E:
            reply = self.generate_client_reply(matching_log, ReplyStatus.SUCCESS)
            self._send_reply_to_client(reply)
            return True

        return self._process_write_request(client_req, existing_log=matching_log)

    def _process_write_request(
        self,
        client_req: ClientRequest,
        existing_log: LogEntry | None = None,
    ) -> bool:
        payload_primary: LeaderPayload
        payload_secondary: LeaderPayload | None = None
        equivocation_targets: set[int] = set()
        backups_snapshot: set[int] | None = None

        if existing_log is None:
            with self._lock:
                seq = len(self.logs) + 1
                payload_primary = self.generate_pre_prepare_msg(client_req, seq)
                new_log_entry = LogEntry(
                    status=LogStatus.PP,
                    view=payload_primary.view,
                    seq=payload_primary.seq,
                    digest=payload_primary.digest,
                    clientReq=client_req,
                    leaderSignature=payload_primary.signature,
                    fromNewView=False,
                )
                self.logs[new_log_entry.seq] = new_log_entry

                raw_equivocation_targets = getattr(self, "equivocation_nodes", []) or []
                if raw_equivocation_targets:
                    backups_snapshot = set(self.get_backups().keys())
                    equivocation_targets = {
                        node_id for node_id in raw_equivocation_targets
                        if node_id in backups_snapshot
                    }
                if equivocation_targets:
                    seq_alt = seq + 1
                    # Keep a twin log entry so the same client request can be
                    # issued with a different sequence number to non-target replicas.
                    payload_secondary = self.generate_pre_prepare_msg(client_req, seq_alt)
                    alt_log_entry = LogEntry(
                        status=LogStatus.PP,
                        view=payload_secondary.view,
                        seq=payload_secondary.seq,
                        digest=payload_secondary.digest,
                        clientReq=client_req,
                        leaderSignature=payload_secondary.signature,
                        fromNewView=False,
                    )
                    self.logs[alt_log_entry.seq] = alt_log_entry
        else:
            with self._lock:
                current_view = self.get_view_number()
                existing_log.view = current_view
                self.logs[existing_log.seq] = existing_log

            message = {
                "type": RequestType.PREPREPARE.value,
                "view": existing_log.view,
                "sequence": existing_log.seq,
                "digest": existing_log.digest,
            }
            message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
            leader_signature = self.get_private_key().sign(
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            with self._lock:
                existing_log.leaderSignature = leader_signature
            payload_primary = LeaderPayload(
                type=RequestType.PREPREPARE,
                leaderID=self.node_id,
                view=existing_log.view,
                seq=existing_log.seq,
                digest=existing_log.digest,
                clientReq=existing_log.clientReq,
                signature=leader_signature,
            )

        if payload_secondary is None or not equivocation_targets:
            backup_ids = set(self.get_backups().keys())
            if backup_ids:
                client_req = payload_primary.clientReq
                if client_req is not None:
                    client_desc = f"client {client_req.senderID} op={client_req.operation}"
                else:
                    client_desc = "client=UNKNOWN"
                # print(
                #     f"Leader {self.node_id} PRE-PREPARE seq {payload_primary.seq} "
                #     f"({client_desc}) -> backups {sorted(backup_ids)}"
                # )
            self._broadcast_pre_prepare(payload_primary)
        else:
            backup_ids = backups_snapshot or set(self.get_backups().keys())
            other_targets = backup_ids - equivocation_targets
            client_req = payload_primary.clientReq
            if client_req is not None:
                client_desc = f"client {client_req.senderID} op={client_req.operation}"
            else:
                client_desc = "client=UNKNOWN"
            # print(
            #     f"Leader {self.node_id} PRE-PREPARE equivocation ({client_desc}): "
            #     f"seq {payload_primary.seq} -> {sorted(equivocation_targets)}, "
            #     f"seq {payload_secondary.seq} -> {sorted(other_targets)}"
            # )
            self._broadcast_pre_prepare(payload_primary, target_ids=equivocation_targets)
            self._broadcast_pre_prepare(payload_secondary, target_ids=other_targets)
        return True

    def _broadcast_pre_prepare(
        self, payload: LeaderPayload, target_ids: set[int] | None = None
    ) -> None:
        payload_dict = LeaderPayloadHelper.to_dict(payload)
        backups = self._filter_dark_nodes(self.get_backups())
        if target_ids is not None:
            filtered_ids = {node_id for node_id in target_ids if node_id in backups}
            backups = {node_id: backups[node_id] for node_id in filtered_ids}
        if not backups:
            return
        self._start_execution_timer(payload.seq)
        # print(f"Leader {self.node_id} broadcasting PRE-PREPARE to backups {[node_id for node_id in backups]}")

        def send_to_backup(node_id: int, backup_node: Node) -> None:
            endpoint = f"http://{backup_node._host}:{backup_node.port_number}"
            try:
                self.timing_attack()
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_pre_prepare(payload_dict)
            except (Fault, ProtocolError, OSError) as exc:
                # print(f"Failed to send PRE-PREPARE to backup {node_id} at {endpoint}: {exc}")
                pass

        with ThreadPoolExecutor(max_workers=max(1, len(backups))) as executor:
            futures = [
                executor.submit(send_to_backup, node_id, backup_node)
                for node_id, backup_node in backups.items()
            ]
            for future in futures:
                future.result()
    
    def validate_prepared_req(self, req: BackupPayload):
        # Verify(pubp​, H(PREPARE∥v∥n∥d), σp​)
        message = {
            "type": req.type.value,
            "view": req.view,
            "sequence": req.seq,
            "digest": req.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")

        leader_public_key = self.get_backups()[req.nodeID].public_key
        try:
            leader_public_key.verify(
                req.signature,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True

        except Exception as e:
            return False
    
    def validate_sender_identity(self, senderID: int, req: BackupPayload):
        return req.nodeID == senderID
    
    def validate_view_num(self, req: BackupPayload):
        return self.get_view_number() == req.view
    
    def validate_log(self, req: BackupPayload):
        log = self.logs[req.seq]
        return log.view == req.view and log.seq == req.seq and log.digest == req.digest
    
    def create_prepare_sign(self, req: BackupPayload):
        message = {
            "type": RequestType.PREPARED.value,
            "view": req.view,
            "sequence": req.seq,
            "digest": req.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)

        return self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    def build_prepare_certificate(self, req: BackupPayload) -> AggregatedSignatures:
        signatures = self.prepared_votes[req.seq]
        msg = Message(
            RequestType.PREPARED,
            req.view,
            req.seq,
            req.digest,
        )
        cert = AggregatedSignatures(signatures=signatures.copy(), message=msg)
        self.prepare_cert = cert
        return cert

    def receive_prepare(self, senderID: int, payload: dict):
        self._ensure_node_active()
        if self.view_change_in_progress:
            # print(f"Leader {self.node_id} ignoring PREPARE during view change.")
            return False
        prepare_req: BackupPayload = BackupPayloadHelper.from_dict(payload)

        with self._lock:
            entry = self.logs.get(prepare_req.seq)
            if entry is None:
                return False

            # Skip the certificate check if this is a new view log, as new view logs need to be reprocessed
            if entry.prepareCertificate is not None and not entry.fromNewView:
                # print(f"\n🔒✅ Leader {self.node_id} [SEQ={prepare_req.seq}] already has PREPARE certificate; Backupe {prepare_req.nodeID} ignoring additional vote.")
                return True

            if not (
                self.validate_prepared_req(prepare_req)
                and self.validate_sender_identity(senderID, prepare_req)
                and self.validate_view_num(prepare_req)
                and self.validate_log(prepare_req)
            ):
                print(f"\n🔓⚠️ Leader {self.node_id} [SEQ={prepare_req.seq}] ❌ Invalid {prepare_req.type.value} from Backup {prepare_req.nodeID}.")
                return False

            votes = self.prepared_votes.get(prepare_req.seq)
            if votes is None:
                votes = {}
                self.prepared_votes[prepare_req.seq] = votes
            if self.node_id not in votes:
                votes[self.node_id] = self.create_prepare_sign(prepare_req)

            if prepare_req.nodeID not in votes:
                votes[prepare_req.nodeID] = prepare_req.signature
            # print(
            #     f"Leader {self.node_id} PREPARE votes for seq {prepare_req.seq}: "
            #     f"{sorted(votes.keys())}"
            # )

            broadcast = False
            if len(votes) >= self.quorum_size():
                # Only proceed if not crashed and condition matches
                if not self.crash and (entry.fromNewView or entry.prepareCertificate is None):
                    self._advance_entry_status(entry, LogStatus.P)
                    entry.prepareCertificate = self.build_prepare_certificate(prepare_req)
                    broadcast = True


        if broadcast:
            self._broadcast_prepare_cert(prepare_req.seq)
        return True

    def _broadcast_prepare_cert(self, seq: int) -> None:
        if self.crash:
            print(f"Leader {self.node_id} crash mode: skipping PREPARE-CERT broadcast for seq {seq}")
            return
        backups = self._filter_dark_nodes(self.get_backups())
        if not backups:
            return
        with self._lock:
            log = self.logs[seq]
            self._advance_entry_status(log, LogStatus.P)
            if self.prepare_cert is not None:
                log.prepareCertificate = self.prepare_cert
            certificate = log.prepareCertificate

        if certificate is None:
            return
        
        payload = LeaderCERT(
            type=RequestType.PREPARECERT,
            view=log.view,
            seq=log.seq,
            digest=log.digest,
            certificate=certificate,
        )

        try:
            payload_dict = LeaderCERTHelper.to_dict(payload)
        except Exception as e:
            print(f"Leader {self.node_id} error converting PREPARE-CERT to dict for seq {seq}: {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
            return

        # print(f"\nLeader {self.node_id} broadcasting PREPARE-CERT for seq {seq} to backups {[node_id for node_id in backups]}")

        def send_to_backup(node_id: int, backup_node: Node) -> None:
            endpoint = f"http://{backup_node._host}:{backup_node.port_number}"
            try:
                self.timing_attack()
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_prepare_cert(payload_dict)
            except (Fault, ProtocolError, OSError) as exc:
                # print(f"Failed to send PREPARE-CERT to backup {node_id} at {endpoint}: {exc}")
                pass

        with ThreadPoolExecutor(max_workers=max(1, len(backups))) as executor:
            futures = [executor.submit(send_to_backup, node_id, node) for node_id, node in backups.items()]
            for future in futures:
                future.result()

    def validate_commit_req(self, req: BackupPayload):
        if req.type != RequestType.COMMIT:
            return False
        message = {
            "type": req.type.value,
            "view": req.view,
            "sequence": req.seq,
            "digest": req.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        public_key = self.get_backups()[req.nodeID].public_key
        try:
            public_key.verify(
                req.signature,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False

    def build_commit_certificate(self, req: BackupPayload) -> AggregatedSignatures:
        signatures = self.commit_votes[req.seq]
        msg = Message(
            RequestType.COMMIT,
            req.view,
            req.seq,
            req.digest,
        )
        cert = AggregatedSignatures(signatures=signatures.copy(), message=msg)
        self.commit_cert = cert
        return cert
    
    def create_commit_sign(self, req: BackupPayload):
        message = {
            "type": RequestType.COMMIT.value,
            "view": req.view,
            "sequence": req.seq,
            "digest": req.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)
        return self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    
    def receive_commit(self, senderID: int, payload: dict):
        self._ensure_node_active()
        if self.view_change_in_progress:
            print(f"Leader {self.node_id} ignoring COMMIT during view change.")
            return False
        commit_req = BackupPayloadHelper.from_dict(payload)

        broadcast = False

        with self._lock:
            entry = self.logs.get(commit_req.seq)
            if entry is None:
                return False

            # Skip the certificate check if this is a new view log, as new view logs need to be reprocessed
            if entry.commitCertificate is not None and not entry.fromNewView:
                # print(f"\n🔒✅ Leader {self.node_id} [SEQ={commit_req.seq}] already has COMMIT certificate; ignoring additional vote.")
                return True

            if not (
                self.validate_commit_req(commit_req)
                and self.validate_sender_identity(senderID, commit_req)
                and self.validate_view_num(commit_req)
                and self.validate_log(commit_req)
            ):
                # print(f"\n🔓⚠️ Leader {self.node_id} [SEQ={commit_req.seq}] ❌ Invalid {commit_req.type.value} from Backup {commit_req.nodeID}.")
                return False

            votes = self.commit_votes.setdefault(commit_req.seq, {})
            if self.node_id not in votes:
                votes[self.node_id] = self.create_commit_sign(commit_req)

            if commit_req.nodeID not in votes:
                votes[commit_req.nodeID] = commit_req.signature

            if (len(votes) >= self.quorum_size() or entry.fromNewView) and \
                (not entry.commitCertificate or entry.fromNewView):

                self._advance_entry_status(entry, LogStatus.C)
                entry.commitCertificate = self.build_commit_certificate(commit_req)
                broadcast = True

        if broadcast:
            self._broadcast_commit_cert(commit_req.seq)
        return True
    
    def _broadcast_commit_cert(self, seq: int) -> None:
        if self.crash:
            print(f"Leader {self.node_id} crash mode: skipping COMMIT-CERT broadcast for seq {seq}")
            return
        backups = self._filter_dark_nodes(self.get_backups())
        if not backups:
            return
        with self._lock:
            log = self.logs[seq]
            self._advance_entry_status(log, LogStatus.C)
            if self.commit_cert is not None:
                log.commitCertificate = self.commit_cert
            certificate = log.commitCertificate

        if certificate is None:
            return
        
        self.execute_log(self.logs[seq])

        payload = LeaderCERT(
            type=RequestType.COMMITCERT,
            view=log.view,
            seq=log.seq,
            digest=log.digest,
            certificate=certificate,
        )

        try:
            payload_dict = LeaderCERTHelper.to_dict(payload)
        except Exception as e:
            print(f"Leader {self.node_id} error converting COMMIT-CERT to dict for seq {seq}: {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()
            return
        
        # print(f"\nLeader {self.node_id} broadcasting COMMIT-CERT for seq {seq} to backups {[node_id for node_id in backups]}")

        def send_to_backup(node_id: int, backup_node: Node) -> None:
            endpoint = f"http://{backup_node._host}:{backup_node.port_number}"
            try:
                self.timing_attack()
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_commit_cert(payload_dict)
            except (Fault, ProtocolError, OSError) as exc:
                # print(f"Failed to send COMMIT-CERT to backup {node_id} at {endpoint}: {exc}")
                pass

        with ThreadPoolExecutor(max_workers=max(1, len(backups))) as executor:
            futures = [executor.submit(send_to_backup, node_id, node) for node_id, node in backups.items()]
            for future in futures:
                future.result()
    
    def generate_client_reply(self, log: LogEntry, res: ReplyStatus, value: int | None = None) -> ClientReply:
        #⟨REPLY,v,t,c,i,r⟩σi​​
        message = {
            "type": RequestType.REPLY.value,
            "view": log.view,
            "timeStamp": log.clientReq.timeStamp,
            "clientID": log.clientReq.senderID,
            "nodeID": self.node_id,
            "result": res.value
        }
        if value is not None:
            message["value"] = value
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)
        signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return ClientReply(
            type=RequestType.REPLY,
            view=log.view,
            timeStamp=log.clientReq.timeStamp,
            clientID=log.clientReq.senderID,
            nodeID=self.node_id,
            result=res,
            signature=signature,
            value=value,
        )

    def _generate_read_only_reply(self, client_req: ClientRequest, balance: int) -> ClientReply:
        view = self.get_view_number()
        message = {
            "type": RequestType.REPLY.value,
            "view": view,
            "timeStamp": client_req.timeStamp,
            "clientID": client_req.senderID,
            "nodeID": self.node_id,
            "result": ReplyStatus.SUCCESS.value,
            "value": balance,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)
        signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return ClientReply(
            type=RequestType.REPLY,
            view=view,
            timeStamp=client_req.timeStamp,
            clientID=client_req.senderID,
            nodeID=self.node_id,
            result=ReplyStatus.SUCCESS,
            signature=signature,
            value=balance,
        )

    def _send_reply_to_client(self, reply: ClientReply) -> None:
        endpoint = self.linear_pbft.get_client_endpoint(reply.clientID)
        if endpoint is None:
            print(f"Cannot deliver reply to client {reply.clientID}: endpoint unknown.")
            return
        payload = ClientReplyHelper.to_dict(reply)
        host, port = endpoint
        try:
            with ServerProxy(f"http://{host}:{port}", allow_none=True) as proxy:
                proxy.receive_reply(payload)
        except (Fault, ProtocolError, OSError):
            pass
    
    def execute_log(self, log: LogEntry):
        # Check if all previous sequence numbers are executed before executing this one
        with self._lock:
            for prev_seq in range(1, log.seq):
                prev_log = self.logs.get(prev_seq)
                if prev_log is None or prev_log.status != LogStatus.E:
                    return
                
        # Handle case where clientReq is None or operation doesn't exist
        if log.clientReq is None or not hasattr(log.clientReq, 'operation') or log.clientReq.operation is None:
            # Mark as executed and move forward without performing any operation
            with self._lock:
                self._advance_entry_status(log, LogStatus.E)
                from_new_view = log.fromNewView
                if from_new_view:
                    log.fromNewView = False
            self._stop_execution_timer(log.seq, "executed")
            return
        
        try:
            operation: RequestInfo = parse_transfer_operation(log.clientReq.operation)
        except (ValueError, AttributeError, TypeError) as e:
            # If parsing fails, just mark as executed and move forward
            print(f"Leader {self.node_id} failed to parse operation for seq {log.seq}: {e}")
            with self._lock:
                self._advance_entry_status(log, LogStatus.E)
                from_new_view = log.fromNewView
                if from_new_view:
                    log.fromNewView = False
            self._stop_execution_timer(log.seq, "executed")
            return
        
        sender_id = operation.sender
        receiver_id = operation.receiver
        amount = operation.amt

        if operation.read_only:
            with self._lock:
                balance = self.get_client_balance(sender_id) or 0
            reply = self.generate_client_reply(log, ReplyStatus.SUCCESS, value=balance)
        else:
            success = False
            with self._lock:
                sender_balance = self.get_client_balance(sender_id) or 0
                receiver_balance = self.get_client_balance(receiver_id) or 0 if receiver_id is not None else 0
                if receiver_id is not None and amount is not None and sender_balance >= amount:
                    self.set_client_balance(sender_id, sender_balance - amount)
                    self.set_client_balance(receiver_id, receiver_balance + amount)
                    success = True

            reply_status = ReplyStatus.SUCCESS if success else ReplyStatus.FAILED
            reply = self.generate_client_reply(log, reply_status)

        with self._lock:
            self._advance_entry_status(log, LogStatus.E)
            from_new_view = log.fromNewView
            if from_new_view:
                log.fromNewView = False
        if not from_new_view:
            self._send_reply_to_client(reply)
        self._stop_execution_timer(log.seq, "executed")

    def receive_view_change(self, payload: dict) -> bool:
        message = ViewChangeHelper.from_dict(payload)
        if self._view_change_quorum_reached and self._view_change_quorum_view == message.view:
            return True
        if not self.validate_view_change_msg(message):
            return False
        current_view = self.get_view_number()
        if message.view <= current_view:
            return True
        if not self.validate_view_change_num(message):
            return False
        view_votes = self._view_change_votes.get(message.view)
        if view_votes is None:
            view_votes = {}
            self._view_change_votes[message.view] = view_votes
        view_votes[message.nodeID] = message
        # print(
        #     f"Leader {self.node_id} accepted VIEW-CHANGE for view {message.view} "
        #     f"from node {message.nodeID} (total votes={len(view_votes)})"
        # )
        required = max(0, self.linear_pbft.quorum_size())
        if len(view_votes) >= required:
            self._view_change_quorum_reached = True
            self._view_change_quorum_view = message.view
            self._stop_view_change_timer("quorum reached")
            self._cast_new_view(message.view)
        return True
    
    def _cast_new_view(self, view: int) -> None:
        if self.node_id == view % self.linear_pbft.n:
            self.linear_pbft.generate_new_leader(self, self.node_id, True, view, self._view_change_votes)

    def collect_unique_prepared_entries(
        self, view_change_msgs: dict[int, ViewChangeInfo], new_view: int
    ) -> list[LeaderPayload]:
        
        # 1. Compute max sequence number across all P sets
        max_seq = max((max(vc.P.keys()) for vc in view_change_msgs.values() if vc.P), default=0)

        # 2. Merge all P sets uniquely
        unique_P: dict[int, ViewChangePreparedMsg] = {}
        for vc in view_change_msgs.values():
            for seq, pmsg in vc.P.items():
                existing = unique_P.get(seq)
                if not existing or pmsg.preprepare.view > existing.preprepare.view:
                    unique_P[seq] = pmsg

        # 3. Signing helper
        def sign_message(payload: dict) -> bytes:
            message_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
            message_bytes = self._apply_sign_attack(message_bytes)
            return self.get_private_key().sign(
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )

        # 4. Build new PRE-PREPARE list
        pre_prepared_msgs: list[LeaderPayload] = []
        for seq in range(1, max_seq + 1):
            prepared = unique_P.get(seq)
            digest = prepared.preprepare.digest if prepared else "None"
            clientReq = prepared.preprepare.clientReq if prepared else "None"

            payload = {
                "type": RequestType.PREPREPARE.value,
                "view": new_view,
                "sequence": seq,
                "digest": digest,
            }
            sig = sign_message(payload)

            pre_prepared_msgs.append(
                LeaderPayload(
                    type=RequestType.PREPREPARE,
                    leaderID=self.node_id,
                    view=new_view,
                    seq=seq,
                    digest=digest,
                    clientReq=clientReq,
                    signature=sig,
                )
            )

        return pre_prepared_msgs

    
    def _create_new_view_payload(
        self, view: int, view_change_msgs: dict[int, dict[int, ViewChangeInfo]]
    ) -> NewViewPayload:
        per_view_msgs = view_change_msgs.get(view)
        if not per_view_msgs:
            raise ValueError(f"No VIEW-CHANGE messages recorded for view {view}.")

        cur_V: list[ViewChangeInfo] = list(per_view_msgs.values())
        cur_O: list[LeaderPayload] = self.collect_unique_prepared_entries(per_view_msgs, view)

        message = {
            "type": RequestType.NEWVIEW.value,
            "view": view,
            "V": [ViewChangeHelper.to_dict(vc) for vc in cur_V],
            "O": [LeaderPayloadHelper.to_dict(entry) for entry in cur_O],
            "nodeID": self.node_id,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)

        new_view_signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        return NewViewPayload(
            type=RequestType.NEWVIEW,
            view=view,
            V=cur_V,
            O=cur_O,
            nodeID=self.node_id,
            signature=new_view_signature,
        )
    
    def update_local_new_view_msg(self, msgs: list[LeaderPayload]):
        if not msgs:
            with self._lock:
                self.logs.clear()
            return

        with self._lock:
            for msg in msgs:
                log_entry = self.logs.get(msg.seq)
                if log_entry is not None:
                    log_entry.view = msg.view
                    log_entry.digest = msg.digest
                    log_entry.clientReq = msg.clientReq
                    log_entry.leaderSignature = msg.signature
                    log_entry.fromNewView = True
                else:
                    self.logs[msg.seq] = LogEntry(
                        status=LogStatus.PP,
                        view=msg.view,
                        seq=msg.seq,
                        digest=msg.digest,
                        clientReq=msg.clientReq,
                        leaderSignature=msg.signature,
                        fromNewView=True,
                    )
            self.logs = dict(sorted(self.logs.items()))

    
    def trigger_new_view_by_leader(self, view: int, view_change_msgs: dict[int, dict[int, ViewChangeInfo]]):
        if not view_change_msgs:
            return
        self.new_view_in_progress = True
        try:
            payload: NewViewPayload = self._create_new_view_payload(view, view_change_msgs)
            self._record_new_view_payload(payload)
            self.update_local_new_view_msg(payload.O)
            self._broadcast_new_view(payload)
        except ValueError as exc:
            print(f"Leader {self.node_id} NEW-VIEW generation failed: {exc}")
            return
        finally:
            self.new_view_in_progress = False
    
    def _broadcast_new_view(self, payload: NewViewPayload) -> None:
        if self.crash:
            return
        payload_dict = NewViewHelper.to_dict(payload)
        backups = self.get_backups()

        def send(node_id: int, node: Node) -> None:
            endpoint = f"http://{node._host}:{node.port_number}"
            try:
                self.timing_attack()
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_new_view(payload_dict)
            except (Fault, ProtocolError, OSError) as exc:
                # print(f"Leader {self.node_id} failed to send NEW-VIEW to Node {node_id}: {exc}")
                pass

        if not backups:
            return

        with ThreadPoolExecutor(max_workers=max(1, len(backups))) as executor:
            futures = [executor.submit(send, node_id, node) for node_id, node in backups.items()]
            for future in futures:
                future.result()
