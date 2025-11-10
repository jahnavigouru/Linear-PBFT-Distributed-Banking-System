from __future__ import annotations

import hashlib
import json
import random
import threading
import time
from typing import TYPE_CHECKING, Dict, Optional
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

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
    BackupPayload,
    ClientReply,
    ClientRequest,
    LeaderCERT,
    LeaderPayload,
    LogEntry,
    LogStatus,
    NewViewPayload,
    PrepareData,
    ReplyStatus,
    RequestInfo,
    RequestType,
    ViewChangeInfo,
    ViewChangePreparedMsg,
)
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from server.leader import Leader
from server.node import Node
from xmlrpc.client import Fault, ProtocolError, ServerProxy

if TYPE_CHECKING:
    from client.client import Client
    from linear_pbft import LinearPBFT

class Backup(Node):
    def __init__(self, node: Node, logs: Dict[int, LogEntry] | None, linear_pbft: "LinearPBFT") -> None:
        # Share state with the underlying node so backup instances stay in sync.
        self.__dict__ = node.__dict__
        self.linear_pbft = linear_pbft
        self.logs = dict(logs) if logs is not None else {}
        self._lock = threading.Lock()
        self._execution_timers: Dict[int, float] = {}
        self._execution_timer_handles: Dict[int, threading.Timer] = {}
        self._execution_timeout: float = random.uniform(5.2, 6.0)
        self._view_change_votes: dict[int, dict[int, ViewChangeInfo]] = {}
        self.proposed_view_number: int | None = None
        self._view_change_timer: threading.Timer | None = None
        self._view_change_timer_view: int | None = None
        self._view_change_timeout: float = 5.0
        self._view_change_quorum_reached: bool = False
        self._view_change_quorum_view: int | None = None
        self._new_view_timer: threading.Timer | None = None
        self._new_view_timer_view: int | None = None
        self._new_view_timeout: float = 2.0
        self.new_view_in_progress: bool = False

        if self._server:
            self._server.register_function(self.receive_pre_prepare, "receive_pre_prepare")
            self._server.register_function(self.receive_prepare_cert, "receive_prepare_cert")
            self._server.register_function(self.receive_commit_cert, "receive_commit_cert")
            self._server.register_function(self.handle_client_read_only_req, "handle_client_read_only_req")
            self._server.register_function(self.handle_client_retry, "handle_client_retry")
            self._server.register_function(self.receive_view_change, "receive_view_change")
            self._server.register_function(self.receive_new_view, "receive_new_view")
    
    def _ensure_node_active(self, node: Node | None = None) -> None:
        subject = node if node is not None else self
        if not subject.is_active:
            raise ConnectionResetError("Simulated network drop")
        
    def get_logs(self) -> Dict[int, LogEntry]: 
        return self.logs

    def get_view_number(self):
        return self.linear_pbft.get_view_number()

    def get_clients(self) -> Dict[int, "Client"]:
        return self.linear_pbft.clients
    
    def get_leader(self) -> Leader:
        return self.linear_pbft.leader
    
    def get_backups(self) -> Dict[int, Node]:
        return self.linear_pbft.get_backups()

    def _should_skip_node(self, node_id: int) -> bool:
        return bool(self.in_dark_on) and node_id in self.in_dark_on

    def _should_block_for_new_view(self, source: str) -> bool:
        if self.new_view_in_progress:
            print(f"Backup {self.node_id} ignoring {source} while NEW-VIEW is in progress.")
            return True
        return False

    def start_new_view_wait(self, view: int) -> None:
        # Transition out of the previous view-change so we can wait for NEW-VIEW
        self.view_change_in_progress = False
        self._view_change_quorum_reached = False
        self._view_change_quorum_view = None
        self.new_view_in_progress = True
        self._start_new_view_timer(view)

    @staticmethod
    def _advance_entry_status(entry: LogEntry, new_status: LogStatus) -> bool:
        if should_advance_status(entry.status, new_status):
            entry.status = new_status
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
            # print(f"🔒✅ Backup {self.node_id} - Client request signature verified successfully.")
            return True

        except Exception as e:
            print(f"🔓⚠️ Backup {self.node_id} - Invalid client signature:", e)
            return False
        
    def handle_client_retry(self, payload: dict) -> bool:
        self._ensure_node_active()
        if self._should_block_for_new_view("client retry"):
            return False
        if self.crash:
            return False
        try:
            client_req: ClientRequest = ClientRequestHelper.client_request_from_dict(payload)
        except ValueError as exc:
            print(f"Backup {self.node_id} invalid retry payload: {exc}")
            return False

        client = self.get_clients().get(client_req.senderID)
        if client is None:
            print(f"Backup {self.node_id} retry rejected: client {client_req.senderID} unknown.")
            return False
        if not self.validate_client_req(client, client_req):
            print(f"Backup {self.node_id} retry rejected: invalid client signature.")
            return False

        try:
            request_info = parse_transfer_operation(client_req.operation)
        except ValueError as exc:
            print(f"Backup {self.node_id} retry rejected: malformed operation {client_req.operation!r}: {exc}")
            return False

        matching_log: LogEntry | None = None
        with self._lock:
            for log in self.logs.values():
                entry_req = log.clientReq
                if entry_req is None:
                    continue
                if entry_req.senderID == client_req.senderID and entry_req.timeStamp == client_req.timeStamp:
                    matching_log = log
                    break

        # print(
        #     f"Backup {self.node_id} handling retry for client {client_req.senderID} "
        #     f"(timestamp={client_req.timeStamp:.6f}); log {'found' if matching_log else 'missing'}."
        # )

        if matching_log is not None:
            if request_info.read_only:
                return self.handle_client_read_only_req(client_req.senderID, payload)
            if matching_log.status == LogStatus.E:
                reply = self.generate_client_reply(matching_log, ReplyStatus.SUCCESS)
                self._send_reply_to_client(reply)
                return True
            else:
                pass
        return False
    
    def handle_client_read_only_req(self, client_id, payload: dict):
        self._ensure_node_active()
        client_req: ClientRequest = ClientRequestHelper.client_request_from_dict(payload)
        client = self.get_clients()[client_id]
        valid: bool = self.validate_client_req(client, client_req)
        if not valid:
            return False
        if self.crash:
            # print(f"Backup {self.node_id} crash mode: suppressing read-only reply for client {client_id}")
            return False

        try:
            request_info = parse_transfer_operation(client_req.operation)
        except ValueError as exc:
            print(f"Backup {self.node_id} invalid read-only op {client_req.operation!r}: {exc}")
            return False

        if not request_info.read_only:
            # print(
            #     f"Backup {self.node_id} received non read-only request {client_req.operation!r}; ignoring."
            # )
            return False

        with self._lock:
            balance = self.get_client_balance(request_info.sender) or 0

        reply = self._generate_read_only_reply(client_req, balance)
        self._send_reply_to_client(reply)
        return True
        
    def validate_signature(self, req: LeaderPayload):
        # Verify(pubp​, H(PRE-PREPARE∥v∥n∥d), σp​)
        message = {
            "type": req.type.value,
            "view": req.view,
            "sequence": req.seq,
            "digest": req.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")

        leader_public_key = self.get_leader().public_key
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

    def validate_sender(self, req: LeaderPayload):
        """Validate if the sender is primary"""
        return req.leaderID == self.get_leader().node_id

    def validate_view_num(self, req: LeaderPayload):
        return self.get_view_number() == req.view
    
    def validate_client_sign(self, req: LeaderPayload):
        #Verify(pubc​,H(REQUEST∣o∣t∣c),σc​)
        message = {
            "type": RequestType.REQUEST.value,
            "operation": req.clientReq.operation,
            "timestamp": req.clientReq.timeStamp,
            "client_id": req.clientReq.senderID,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")

        client: Client = self.get_clients()[req.clientReq.senderID]
        c_public_key = client.public_key
        try:
            c_public_key.verify(
                req.clientReq.signature,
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
    
    def validate_seq_log(self, req: LeaderPayload):
        if req.seq not in self.logs:
            return True
        
        entry = self.logs[req.seq]

        if entry.view == req.view and entry.digest != req.digest:
            return False
        
        return True
    
    def generate_prepare_msg(self, leaderReq: LeaderPayload) -> BackupPayload:
        message = {
            "type": RequestType.PREPARED.value,
            "view": leaderReq.view,
            "sequence": leaderReq.seq,
            "digest": leaderReq.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)

        backup_signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        return BackupPayload(
            RequestType.PREPARED,
            self.node_id,
            leaderReq.view,
            leaderReq.seq,
            leaderReq.digest,
            backup_signature
        )

    def _start_execution_timer(self, seq: int) -> None:
        with self._lock:
            if seq in self._execution_timer_handles:
                print(
                    f"Backup {self.node_id} already has execution timer running for seq={seq}; skipping restart."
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
        #     f"Backup {self.node_id} started execution timer for seq={seq} "
        #     f"(timeout={self._execution_timeout:.1f}s) at ({readable_ts})"
        # )

    def _stop_execution_timer(self, seq: int, reason: str) -> None:
        timer: Optional[threading.Timer] = None
        start_time: Optional[float] = None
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
            #     f"Backup {self.node_id} stopped execution timer for seq={seq} ({reason}) after {elapsed:.3f}s"
            # )
            pass
        else:
            # print(
            #     f"Backup {self.node_id} stopped execution timer for seq={seq} ({reason})."
            # )
            pass
    
    def _create_view_change_msg(self) -> ViewChangeInfo:
        # <VIEW-CHANGE,v+1,n,C,P,i>𝜎i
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

    def _handle_execution_timeout(self, seq: int) -> None:
        start_time: Optional[float] = None
        with self._lock:
            start_time = self._execution_timers.pop(seq, None)
            self._execution_timer_handles.pop(seq, None)
        if start_time is None:
            return
        elapsed = time.time() - start_time
        with self._lock:
            log_entry: Optional[LogEntry] = self.logs.get(seq)
            higher_seq_count = sum(1 for log_seq in self.logs if log_seq > seq)
            is_committed = log_entry is not None and log_entry.status == LogStatus.C
        status = log_entry.status.value if log_entry is not None else "MISSING"
        # print(
        #     f"Backup {self.node_id} execution timer expired for seq={seq} after {elapsed:.3f}s "
        #     f"(log status={status}, higher_seq_logs={higher_seq_count})"
        # )

        if ((not is_committed) or higher_seq_count == 0) and not self.view_change_in_progress:
            self._trigger_view_change()

    def _trigger_view_change(self) -> None:
        with self._lock:
            if self.view_change_in_progress:
                print(f"Backup {self.node_id} view change already in progress; skipping new trigger.")
                return
            self.view_change_in_progress = True
        # print(f"Backup {self.node_id} trigger view change")
        self._view_change_quorum_reached = False
        self._view_change_quorum_view = None
        message: ViewChangeInfo = self._create_view_change_msg()
        view_votes = self._view_change_votes.get(message.view)
        if view_votes is None:
            view_votes = {}
            self._view_change_votes[message.view] = view_votes
        view_votes[self.node_id] = message
        self._broadcast_view_change(message)
        self._start_view_change_timer(message.view)

    def receive_pre_prepare(self, payload: dict) -> bool:
        self._ensure_node_active()
        if self.view_change_in_progress:
            # print(f"Backup {self.node_id} ignoring PRE-PREPARE during view change.")
            return False
        leaderReq: LeaderPayload = LeaderPayloadHelper.from_dict(payload)
        validations = [
            ("leader signature", self.validate_signature),
            ("sender identity", self.validate_sender),
            ("view number", self.validate_view_num),
            ("client signature", self.validate_client_sign),
            ("sequence log", self.validate_seq_log),
        ]

        for name, func in validations:
            if not func(leaderReq):
                print(f"\n🔓⚠️ Backup {self.node_id} [SEQ={leaderReq.seq}] ❌ Invalid {leaderReq.type.value} - {name} in PRE-PREPARE.")
                return False
            
        self._start_execution_timer(leaderReq.seq)
        with self._lock:
            log: LogEntry = LogEntry(
                status=LogStatus.PP,
                view=leaderReq.view,
                seq=leaderReq.seq,
                digest=leaderReq.digest,
                clientReq=leaderReq.clientReq,
                leaderSignature=leaderReq.signature,
                fromNewView=False,
            )
            self.logs[log.seq] = log
        if self.crash:
            return True
        self.send_prepare(leaderReq)
        return True
    
    def send_prepare(self, leaderReq: LeaderPayload):
        if self.crash:
            return
        payload: BackupPayload = self.generate_prepare_msg(leaderReq)
        leader = self.get_leader()
        if self._should_skip_node(leader.node_id):
            # print(f"Backup {self.node_id} dark mode: suppressing PREPARE RPC to Leader {leader.node_id}")
            return
        endpoint = f"http://{leader._host}:{leader.port_number}"
        payload_dict = BackupPayloadHelper.to_dict(payload)
        try:
            with ServerProxy(endpoint, allow_none=True) as proxy:
                proxy.receive_prepare(self.node_id, payload_dict)
        except (Fault, ProtocolError, OSError) as exc:
            # print(f"Backup {self.node_id} failed to send PREPARE to leader at {endpoint}: {exc}")
            pass

    def receive_prepare_cert(self, payload: dict) -> bool:
        self._ensure_node_active()
        if self.crash:
            return False
        if self.view_change_in_progress:
            print(f"Backup {self.node_id} ignoring PREPARE-CERT during view change.")
            return False
        prepare_cert: LeaderCERT = LeaderCERTHelper.from_dict(payload)
        with self._lock:
            entry: LogEntry = self.logs.get(prepare_cert.seq)
            if entry is None:
                return False
            self._advance_entry_status(entry, LogStatus.P)
            entry.prepareCertificate = prepare_cert.certificate

        self.send_commit(prepare_cert)
    
    def generate_commit_msg(self, leaderReq: LeaderCERT):
        message = {
            "type": RequestType.COMMIT.value,
            "view": leaderReq.view,
            "sequence": leaderReq.seq,
            "digest": leaderReq.digest,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        message_bytes = self._apply_sign_attack(message_bytes)

        backup_signature = self.get_private_key().sign(
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        return BackupPayload(
            RequestType.COMMIT,
            self.node_id,
            leaderReq.view,
            leaderReq.seq,
            leaderReq.digest,
            backup_signature
        )
    
    def send_commit(self, leaderReq: LeaderCERT):
        if self.crash:
            return
        payload: BackupPayload = self.generate_commit_msg(leaderReq)
        leader = self.get_leader()
        if self._should_skip_node(leader.node_id):
            # print(f"Backup {self.node_id} dark mode: suppressing COMMIT RPC to Leader {leader.node_id}")
            return
        endpoint = f"http://{leader._host}:{leader.port_number}"
        payload_dict = BackupPayloadHelper.to_dict(payload)
        try:
            with ServerProxy(endpoint, allow_none=True) as proxy:
                proxy.receive_commit(self.node_id, payload_dict)
        except (Fault, ProtocolError, OSError) as exc:
            # print(f"Backup {self.node_id} failed to send COMMIT to leader at {endpoint}: {exc}")
            pass

    def receive_commit_cert(self, payload: dict) -> bool:
        self._ensure_node_active()
        if self.crash:
            return False
        if self.view_change_in_progress:
            print(f"Backup {self.node_id} ignoring COMMIT-CERT during view change.")
            return False
        cert = LeaderCERTHelper.from_dict(payload)
        with self._lock:
            entry = self.logs.get(cert.seq)
            if entry is None:
                return False
            self._advance_entry_status(entry, LogStatus.C)
            entry.commitCertificate = cert.certificate
        
        self.execute_log(self.logs[cert.seq])
        return True
    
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
                    # Previous sequence number not executed yet, skip execution
                    return

        # Handle case where clientReq is None or operation doesn't exist
        if log.clientReq is None or not hasattr(log.clientReq, 'operation') or log.clientReq.operation is None:
            # Mark as executed and move forward without performing any operation
            with self._lock:
                self._advance_entry_status(log, LogStatus.E)
                from_new_view = log.fromNewView
                if from_new_view:
                    log.fromNewView = False
            self._stop_execution_timer(log.seq, "log executed")
            return

        try:
            operation: RequestInfo = parse_transfer_operation(log.clientReq.operation)
        except (ValueError, AttributeError, TypeError) as e:
            # If parsing fails, just mark as executed and move forward
            print(f"Backup {self.node_id} failed to parse operation for seq {log.seq}: {e}")
            with self._lock:
                self._advance_entry_status(log, LogStatus.E)
                from_new_view = log.fromNewView
                if from_new_view:
                    log.fromNewView = False
            self._stop_execution_timer(log.seq, "log executed")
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
        self._stop_execution_timer(log.seq, "log executed")

    def _broadcast_view_change(self, message: ViewChangeInfo) -> None:
        payload = ViewChangeHelper.to_dict(message)
        nodes = self.linear_pbft.get_all_nodes()
        def send(node_id: int, node: Node) -> None:
            endpoint = f"http://{node._host}:{node.port_number}"
            try:
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_view_change(payload)
            except (Fault, ProtocolError, OSError) as exc:
                print(f"Backup {self.node_id} failed to send VIEW-CHANGE to Node {node_id}: {exc}")

        targets = {nid: node for nid, node in nodes.items() if nid != self.node_id}
        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as executor:
            futures = [executor.submit(send, node_id, node) for node_id, node in targets.items()]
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
            # print(f"Backup {self.node_id} stopped view change timer ({reason}).")   
            pass 

    def _handle_view_change_timer_expiry(self, view: int) -> None:
        if self._view_change_quorum_reached:
            # print(f"Backup {self.node_id} view change timer timeout: quorum already reached for view {view}.")
            pass
        else:
            # print(f"Backup {self.node_id} View change timer is stopping for view {view}.")
            pass
        self._view_change_timer = None
        self._view_change_timer_view = None

    def _start_new_view_timer(self, view: int) -> None:
        if self._new_view_timer is not None:
            self._new_view_timer.cancel()
        self._new_view_timer_view = view
        timer = threading.Timer(
            self._new_view_timeout,
            self._handle_new_view_timer_expiry,
            args=(view,),
        )
        self._new_view_timer = timer
        timer.start()
        # print(
        #     f"Backup {self.node_id} waiting for NEW-VIEW message for view {view} "
        #     f"(timeout={self._new_view_timeout:.1f}s)."
        # )

    def _stop_new_view_timer(self, reason: str) -> None:
        timer = self._new_view_timer
        if timer is not None:
            timer.cancel()
        self._new_view_timer = None
        self._new_view_timer_view = None
        if reason:
            # print(f"Backup {self.node_id} stopped NEW-VIEW wait timer ({reason}).")
            pass

    def _handle_new_view_timer_expiry(self, view: int) -> None:
        self._new_view_timer = None
        self._new_view_timer_view = None
        self.new_view_in_progress = False
        current_view = self.get_view_number()
        # print(
        #     f"Backup {self.node_id} NEW-VIEW timer expired for view {view}; current view={current_view}."
        # )
        if not self.view_change_in_progress:
            self._trigger_view_change()

    def validate_view_change_msg(self, req: ViewChangeInfo):
        message = {
            "type": req.type.value,
            "view": req.view,
            "n": req.n,
            "c": req.c, 
            "P": ViewChangeHelper.prepared_list_to_dict(req.P),
            "replica_id": req.nodeID,
        }
        message_bytes = json.dumps(message, sort_keys=True).encode("utf-8")
        sender_node = self.linear_pbft.get_node(req.nodeID)
        if sender_node is None:
            return False
        backup_key = sender_node.public_key
        try:
            backup_key.verify(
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
        
    def validate_view_change_num(self, req: ViewChangeInfo):
        return req.view > self.get_view_number()

    def receive_view_change(self, payload: dict) -> bool:
        message: ViewChangeInfo = ViewChangeHelper.from_dict(payload)
        if self._view_change_quorum_reached and self._view_change_quorum_view == message.view:
            # print(
            #     f"Backup {self.node_id} already formed quorum for view {message.view}; "
            #     f"ignoring additional VIEW-CHANGE from node {message.nodeID}"
            # )
            return True
        if not self.validate_view_change_msg(message):
            # print(
            #     f"Backup {self.node_id} rejecting VIEW-CHANGE from node {message.nodeID} "
            #     f"for view {message.view}: signature/message validation failed"
            # )
            return False
        current_view = self.get_view_number()
        if message.view == current_view:
            # print(
            #     f"Backup {self.node_id} ignoring VIEW-CHANGE for completed view {message.view} "
            #     f"(current view={current_view})."
            # )
            return True
        if not self.validate_view_change_num(message):
            # print(
            #     f"Backup {self.node_id} rejecting VIEW-CHANGE from node {message.nodeID} "
            #     f"for view {message.view}: view number invalid"
            # )
            return False
        view_votes = self._view_change_votes.get(message.view)
        if view_votes is None:
            view_votes = {}
            self._view_change_votes[message.view] = view_votes
        view_votes[message.nodeID] = message
        # print(
        #     f"Backup {self.node_id} accepted VIEW-CHANGE for view {message.view} "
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

    def _apply_new_view_entries(self, entries: list[LeaderPayload]) -> None:
        if not entries:
            with self._lock:
                self.logs.clear()
            return
        with self._lock:
            for msg in entries:
                log_entry = self.logs.get(msg.seq)
                if log_entry is not None:
                    log_entry.view = msg.view
                    log_entry.digest=msg.digest
                    log_entry.clientReq=msg.clientReq
                    log_entry.leaderSignature=msg.signature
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

    def _validate_new_view_freshness(self, new_view: int) -> bool:
        current_view = self.get_view_number()
        if new_view < current_view:
            print(
                f"Backup {self.node_id} ignoring NEW-VIEW {new_view}: already at view {current_view}."
            )
            return False
        return True

    def _validate_new_view_entries(self, entries: list[LeaderPayload]) -> bool:
        validations = [
            ("leader signature", self.validate_signature),
            ("sender identity", self.validate_sender),
        ]
        for entry in entries:
            for name, func in validations:
                if not func(entry):
                    print(
                        f"Backup {self.node_id} NEW-VIEW validation failed for seq={entry.seq}: {name}."
                    )
                    return False
        return True
    
    def _validate_new_view_preprepare_consistency(
        self, entries: list[LeaderPayload], votes: list[ViewChangeInfo], view: int
    ) -> bool:
        # Helper function to normalize digest values
        def norm_digest(d):
            return None if d in (None, "None", "", "null") else d

        # 1️⃣ Handle empty O set (valid only if all view-changes are empty)
        if not entries:
            if all(not vote.P for vote in votes):
                return True
            return False

        # 2️⃣ Sequence continuity check
        seqs = sorted(entry.seq for entry in entries)
        for idx in range(1, len(seqs)):
            if seqs[idx] != seqs[idx - 1] + 1:
                print(f"Backup {self.node_id}: NEW-VIEW invalid — gap between {seqs[idx - 1]} and {seqs[idx]}.")
                return False

        # 3️⃣ Collect all prepared digests from view-changes
        prepared_map: dict[int, set[str]] = {}
        for vote in votes:
            for prepared in vote.P.values():
                seq = prepared.preprepare.seq
                digest = norm_digest(prepared.preprepare.digest)
                prepared_map.setdefault(seq, set()).add(digest or "")

        # 4️⃣ Validate each pre-prepare
        for entry in entries:
            if entry.view != view:
                print(f"Backup {self.node_id}: NEW-VIEW invalid — seq={entry.seq} has wrong view.")
                return False

            digest = norm_digest(entry.digest)

            if entry.clientReq is not None:
                request_json = ClientRequestHelper.client_request_to_json(entry.clientReq)
                expected_digest = hashlib.sha256(request_json.encode("utf-8")).hexdigest()
                if digest != expected_digest:
                    print(f"Backup {self.node_id}: digest mismatch for seq={entry.seq}.")
                    return False

            elif digest is not None:
                print(f"Backup {self.node_id}: seq={entry.seq} has digest={digest} but no clientReq.")
                return False

            prepared_digests = prepared_map.get(entry.seq, set())
            if not prepared_digests:
                if digest is not None:
                    print(f"Backup {self.node_id}: seq={entry.seq} digest not seen in any VC set.")
                    return False
            else:
                if digest is not None and digest not in prepared_digests:
                    print(f"Backup {self.node_id}: seq={entry.seq} digest not found in any VC.")
                    return False

        return True

    def _validate_new_view_votes(self, view: int, votes: list[ViewChangeInfo]) -> bool:
        required = max(0, 2 * self.linear_pbft.f + 1)
        valid_votes = 0
        for vote in votes:
            if not self.validate_view_change_msg(vote):
                continue
            if vote.view != view:
                print(
                    f"Backup {self.node_id} NEW-VIEW vote mismatch: expected view {view}, got {vote.view}."
                )
                continue
            valid_votes += 1
        if valid_votes < required:
            print(
                f"Backup {self.node_id} NEW-VIEW validation failed: only {valid_votes} valid VIEW-CHANGE msgs (need {required})."
            )
            return False
        return True

    def receive_new_view(self, payload: dict) -> bool:
        self._ensure_node_active()
        self.new_view_in_progress = True
        try:
            try:
                leaderReq: NewViewPayload = NewViewHelper.from_dict(payload)
            except Exception as e:
                print(f"Backup {self.node_id} error in NewViewHelper.from_dict: {type(e).__name__}: {e}")
                import traceback
                traceback.print_exc()
                raise
            
            validations = [
                ("NEW-VIEW entries", lambda: self._validate_new_view_entries(leaderReq.O)),
                ("PRE-PREPARE consistency",lambda: self._validate_new_view_preprepare_consistency(leaderReq.O, leaderReq.V, leaderReq.view),),
                ("VIEW-CHANGE quorum", lambda: self._validate_new_view_votes(leaderReq.view, leaderReq.V)),
                ("view freshness", lambda: self._validate_new_view_freshness(leaderReq.view)),
            ]
            for name, check in validations:
                if not check():
                    print(f"Backup {self.node_id} NEW-VIEW validation failed: {name}.")
                    return False
            
            new_view_prepare_msgs: list[BackupPayload] = []
            for entry in leaderReq.O:
                new_view_prepare_msgs.append(self.generate_prepare_msg(entry))
            
            self._apply_new_view_entries(leaderReq.O)
            self._stop_new_view_timer("NEW-VIEW received")
            
            self.view_change_in_progress = False
            self._view_change_quorum_reached = False
            self._view_change_quorum_view = None
            self._stop_view_change_timer("NEW-VIEW received")

            self._broadcast_new_view_prepares(new_view_prepare_msgs)
            return True
        except ValueError as exc:
            print(f"Backup {self.node_id} invalid NEW-VIEW payload: {exc}")
            import traceback
            traceback.print_exc()
            return False
        except Exception as exc:
            print(f"Backup {self.node_id} unexpected error in receive_new_view: {type(exc).__name__}: {exc}")
            import traceback
            traceback.print_exc()
            return False
        finally:
            self.new_view_in_progress = False
    
    def _broadcast_new_view_prepares(self, payloads: list[BackupPayload]) -> None:
        if self.crash or not payloads:
            return

        leader = self.get_leader()
        if self._should_skip_node(leader.node_id):
            return

        endpoint = f"http://{leader._host}:{leader.port_number}"

        for payload in payloads:
            payload_dict = BackupPayloadHelper.to_dict(payload)
            try:
                with ServerProxy(endpoint, allow_none=True) as proxy:
                    proxy.receive_prepare(self.node_id, payload_dict)
            except (Fault, ProtocolError, OSError) as exc:
                print(
                    f"Backup {self.node_id} failed to send PREPARE seq={payload.seq} "
                    f"to Leader {leader.node_id}: {exc}"
                )
