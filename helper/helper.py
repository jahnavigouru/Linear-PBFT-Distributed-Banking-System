from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, is_dataclass
from typing import Any, Dict, Mapping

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

def PrintLog(nodeID: int, entries: list[LogEntry]) -> None:
    for entry in entries:
        def short_hex(data: bytes | str | None, max_len: int = 10) -> str:
            if not data:
                return "None"
            if isinstance(data, bytes):
                data = data.hex()
            return data if len(data) <= max_len else f"{data[:max_len]}..."

        def short_sig_dict(sig_dict: dict[int, bytes] | None) -> dict[int, str] | str:
            if not sig_dict:
                return "None"
            return {rid: short_hex(sig) for rid, sig in sig_dict.items()}

        prepare_sigs = short_sig_dict(entry.prepareCertificate.signatures) if entry.prepareCertificate else "None"
        prepare_msg = (
            {
                "type": entry.prepareCertificate.message.type.value,
                "view": entry.prepareCertificate.message.view,
                "seq": entry.prepareCertificate.message.seq,
            }
            if entry.prepareCertificate else "None"
        )
        commit_sigs = short_sig_dict(entry.commitCertificate.signatures) if entry.commitCertificate else "None"
    
        # Handle clientReq that might be None, string, dict, or ClientRequest
        if entry.clientReq is None:
            client_type = "None"
            client_operation = "None"
            client_timestamp = "None"
            client_id = "None"
            client_signature = "None"
        elif isinstance(entry.clientReq, str):
            client_type = f"<str: {entry.clientReq[:50]}>"
            client_operation = "N/A (string)"
            client_timestamp = "N/A (string)"
            client_id = "N/A (string)"
            client_signature = "N/A (string)"
        elif isinstance(entry.clientReq, dict):
            client_type = str(entry.clientReq.get("type", "Unknown"))
            client_operation = str(entry.clientReq.get("operation", "Unknown"))
            client_timestamp = str(entry.clientReq.get("timeStamp", "Unknown"))
            client_id = str(entry.clientReq.get("senderID", "Unknown"))
            client_signature = short_hex(entry.clientReq.get("signature", b""))
        elif hasattr(entry.clientReq, 'type'):
            # It's a ClientRequest instance
            client_type = entry.clientReq.type.name if hasattr(entry.clientReq.type, 'name') else entry.clientReq.type
            client_operation = entry.clientReq.operation
            client_timestamp = entry.clientReq.timeStamp
            client_id = entry.clientReq.senderID
            client_signature = short_hex(entry.clientReq.signature)
        else:
            client_type = f"<{type(entry.clientReq).__name__}>"
            client_operation = "N/A"
            client_timestamp = "N/A"
            client_id = "N/A"
            client_signature = "N/A"

        print(
            f"\n📜 Log Entry - Replica {nodeID}\n"
            f"  ├─ View Number       : {entry.view}\n"
            f"  ├─ Sequence Number   : {entry.seq}\n"
            f"  ├─ Status            : {entry.status.value if hasattr(entry.status, 'value') else entry.status}\n"
            f"  ├─ Digest            : {short_hex(entry.digest)}\n"
            f"  ├─ Leader Signature  : {short_hex(entry.leaderSignature)}\n"
            f"  ├─ Client Type       : {client_type}\n"
            f"  ├─ Client Operation  : {client_operation}\n"
            f"  ├─ Client Timestamp  : {client_timestamp}\n"
            f"  ├─ Client ID         : {client_id}\n"
            f"  ├─ Client Signature  : {client_signature}\n"
            f"  ├─ Prepare Signatures: {prepare_sigs}\n"
            # f"  ├─ Prepare Message   : {prepare_msg}\n"
            f"  ├─ Commit Signatures : {commit_sigs}\n"
            # f"  └─ Commit Message   : {commit_msg}\n"
        )

def PrintDB(nodeID: int, database: Mapping[int, int]) -> None:
    print(f"\n🏦 Node {nodeID} Client Balances")
    if not database:
        print("  (no entries)")
        return
    for client_id in sorted(database):
        try:
            label = ClientRequestHelper.client_int_to_str(int(client_id))
        except (ValueError, TypeError):
            label = str(client_id)
        print(f"  Client {label}: {database[client_id]}")

def PrintView(nodeID: int, new_view_msgs: Mapping[int, NewViewPayload]) -> None:
    print(f"\n🔭 NEW-VIEW history (requested by Node {nodeID})")
    if not new_view_msgs:
        print("  (no NEW-VIEW payloads recorded)")
        return
    for view in sorted(new_view_msgs):
        payload = new_view_msgs.get(view)
        if payload is None:
            continue
        print(
            f"  View {view}: proposer={payload.nodeID} "
            f"|V|={len(payload.V)} |O|={len(payload.O)}"
        )

def PrintStatus(nodeID: int, log: LogEntry) -> None:
    """Print status information for a log entry."""
    status_value = log.status.value if hasattr(log.status, 'value') else str(log.status)
    print(f"Log Status - Replica {nodeID}, Seq {log.seq}: {status_value}")

def PrintClientReply(reply: ClientReply) -> None:
    def short_hex(data: bytes | str | None, max_len: int = 10) -> str:
        if not data:
            return "None"
        if isinstance(data, bytes):
            data = data.hex()
        return data if len(data) <= max_len else f"{data[:max_len]}..."

    result_value = reply.result.value if hasattr(reply.result, "value") else reply.result
    type_value = reply.type.value if hasattr(reply.type, "value") else reply.type
    value_field = reply.value if reply.value is not None else "N/A"

    print(
        f"\n📬 Client Reply\n"
        f"  ├─ Type        : {type_value}\n"
        f"  ├─ Result      : {result_value}\n"
        f"  ├─ View        : {reply.view}\n"
        f"  ├─ Timestamp   : {reply.timeStamp}\n"
        f"  ├─ Client ID   : {reply.clientID}\n"
        f"  ├─ Node ID     : {reply.nodeID}\n"
        f"  ├─ Value       : {value_field}\n"
        f"  └─ Signature   : {short_hex(reply.signature)}\n"
    )

class ClientRequestHelper:
    @staticmethod
    def client_int_to_str(client_id: int) -> str:
        if client_id < 1:
            raise ValueError("Client ID must be >= 1")
        return chr(ord("A") + client_id - 1)

    @staticmethod
    def client_str_to_int(client_label: str) -> int:
        if not client_label:
            raise ValueError("Client label must be non-empty")
        upper_label = client_label.upper()
        if not upper_label.isalpha() or len(upper_label) != 1:
            raise ValueError("Client label must be a single alphabetic character")
        return ord(upper_label) - ord("A") + 1

    @staticmethod
    def client_request_to_json(request: ClientRequest) -> str:
        """Serializes a ClientRequest into a JSON-formatted string."""
        # If it's already a dict, convert it to JSON
        if isinstance(request, dict):
            return json.dumps(request, sort_keys=True)
        # Use the same dict conversion method
        payload = ClientRequestHelper.client_request_to_dict(request)
        return json.dumps(payload, sort_keys=True)

    @staticmethod
    def client_request_to_dict(request: ClientRequest | None) -> Dict[str, object] | None:
        """Serializes a ClientRequest into a dictionary suitable for network transport."""
        # Handle None case
        if request is None:
            return None
        # If it's already a dict, return it as-is
        if isinstance(request, dict):
            return dict(request)
        # If it's a string, try to parse it as JSON
        if isinstance(request, str):
            # Handle string "None" or empty string
            if request.strip() in ("None", "null", ""):
                return None
            try:
                parsed = json.loads(request)
                if parsed is None:
                    return None
                if isinstance(parsed, dict):
                    return parsed
                # If it's not a dict after parsing, try to convert from dict
                return ClientRequestHelper.client_request_to_dict(parsed)
            except (json.JSONDecodeError, TypeError):
                # If it's not valid JSON, raise an error
                raise TypeError(f"Expected ClientRequest instance, dict, or JSON string, got string that is not valid JSON: {request[:100]}")
        # If it's not a ClientRequest instance, we can't serialize it
        if not isinstance(request, ClientRequest):
            raise TypeError(f"Expected ClientRequest instance, got {type(request)}")
        # Manually construct the dict to avoid asdict() issues
        payload = {
            "type": request.type.value if hasattr(request.type, 'value') else str(request.type),
            "operation": request.operation,
            "timeStamp": request.timeStamp,
            "senderID": request.senderID,
            "signature": request.signature.hex() if isinstance(request.signature, bytes) else str(request.signature),
        }
        return payload

    @staticmethod
    def client_request_from_dict(payload: Mapping[str, Any]) -> ClientRequest:
        """Deserializes a mapping into a ClientRequest instance."""
        data = dict(payload)

        raw_type = data.get("type")
        if raw_type is None:
            raise ValueError("Client request payload missing 'type'")
        if isinstance(raw_type, RequestType):
            request_type = raw_type
        else:
            try:
                request_type = RequestType(str(raw_type))
            except ValueError as exc:
                raise ValueError(f"Invalid client request type: {raw_type}") from exc

        operation = data.get("operation")
        if operation is None:
            raise ValueError("Client request payload missing 'operation'")

        signature_field = data.get("signature", "")
        if isinstance(signature_field, bytes):
            signature = signature_field
        else:
            signature_str = str(signature_field)
            if signature_str:
                try:
                    signature = bytes.fromhex(signature_str)
                except ValueError as exc:
                    raise ValueError("Invalid signature encoding for client request") from exc
            else:
                signature = b""

        timestamp = data.get("timeStamp")
        if timestamp is None:
            client_timestamp = None
        else:
            try:
                client_timestamp = float(timestamp)
            except (TypeError, ValueError) as exc:
                raise ValueError("Invalid timestamp for client request") from exc

        sender_id = data.get("senderID", 0)
        try:
            resolved_sender_id = int(sender_id)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid senderID for client request") from exc

        kwargs = {
            "type": request_type,
            "operation": operation,
            "senderID": resolved_sender_id,
            "signature": signature,
        }
        if client_timestamp is not None:
            kwargs["timeStamp"] = client_timestamp

        return ClientRequest(**kwargs)

class LeaderPayloadHelper:
    @staticmethod
    def to_dict(payload: LeaderPayload) -> Dict[str, object]:
        client_req_dict = None
        if payload.clientReq is not None:
            client_req_dict = json.loads(ClientRequestHelper.client_request_to_json(payload.clientReq))
        return {
            "type": payload.type.value,
            "leaderID": payload.leaderID,
            "view": payload.view,
            "seq": payload.seq,
            "digest": payload.digest,
            "clientReq": client_req_dict,
            "signature": payload.signature.hex(),
        }

    @staticmethod
    def from_dict(data: Mapping[str, object]) -> LeaderPayload:
        type_raw = data.get("type")
        if type_raw is None:
            raise ValueError("Leader payload missing 'type'")
        try:
            message_type = RequestType(type_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid leader payload type: {type_raw}") from exc

        signature_field = data.get("signature", "")
        if isinstance(signature_field, str):
            try:
                signature = bytes.fromhex(signature_field)
            except ValueError as exc:
                raise ValueError("Invalid signature encoding for leader payload") from exc
        elif isinstance(signature_field, bytes):
            signature = signature_field
        else:
            signature = bytes(signature_field)

        client_req = None
        client_req_data = data.get("clientReq")
        if client_req_data is not None:
            try:
                client_req = ClientRequestHelper.client_request_from_dict(client_req_data)
            except Exception as e:
                raise ValueError(f"Failed to deserialize clientReq in LeaderPayload: {e}") from e
        
        return LeaderPayload(
            type=message_type,
            leaderID=int(data["leaderID"]),
            view=int(data["view"]),
            seq=int(data["seq"]),
            digest=str(data["digest"]),
            clientReq=client_req,
            signature=signature,
        )


class BackupPayloadHelper:
    @staticmethod
    def to_dict(payload: BackupPayload) -> Dict[str, object]:
        return {
            "type": payload.type.value,
            "nodeID": payload.nodeID,
            "view": payload.view,
            "seq": payload.seq,
            "digest": payload.digest,
            "signature": payload.signature.hex(),
        }

    @staticmethod
    def from_dict(data: Mapping[str, object]) -> BackupPayload:
        type_raw = data.get("type")
        if type_raw is None:
            raise ValueError("Backup payload missing 'type'")
        try:
            message_type = RequestType(type_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid backup payload type: {type_raw}") from exc

        signature_field = data.get("signature", "")
        if isinstance(signature_field, str):
            try:
                signature = bytes.fromhex(signature_field)
            except ValueError as exc:
                raise ValueError("Invalid signature encoding for backup payload") from exc
        elif isinstance(signature_field, bytes):
            signature = signature_field
        else:
            signature = bytes(signature_field)

        return BackupPayload(
            type=message_type,
            nodeID=int(data["nodeID"]),
            view=int(data["view"]),
            seq=int(data["seq"]),
            digest=str(data["digest"]),
            signature=signature,
        )


class LeaderCERTHelper:
    @staticmethod
    def to_dict(payload: LeaderCERT) -> Dict[str, object]:
        if payload is None:
            raise ValueError("LeaderCERT payload cannot be None")
        
        certificate_dict = None
        if payload.certificate is not None:
            signatures_dict = {}
            if payload.certificate.signatures is not None:
                signatures_dict = {str(node): sig.hex() if isinstance(sig, bytes) else str(sig) 
                                  for node, sig in payload.certificate.signatures.items()}
            
            message_dict = None
            if payload.certificate.message is not None:
                message_dict = {
                    "type": payload.certificate.message.type.value if hasattr(payload.certificate.message.type, 'value') else str(payload.certificate.message.type),
                    "view": payload.certificate.message.view,
                    "seq": payload.certificate.message.seq,
                    "digest": payload.certificate.message.digest if payload.certificate.message.digest is not None else "",
                }
            
            certificate_dict = {
                "signatures": signatures_dict,
                "message": message_dict,
            }
        
        return {
            "type": payload.type.value if hasattr(payload.type, 'value') else str(payload.type),
            "view": payload.view,
            "seq": payload.seq,
            "digest": payload.digest if payload.digest is not None else "",
            "certificate": certificate_dict,
        }

    @staticmethod
    def from_dict(data: Mapping[str, object]) -> LeaderCERT:
        type_raw = data.get("type")
        if type_raw is None:
            raise ValueError("Leader CERT missing 'type'")
        message_type = RequestType(type_raw)

        cert_data = data.get("certificate")
        if not isinstance(cert_data, Mapping):
            raise ValueError("Leader CERT missing 'certificate'")

        message_data = cert_data.get("message")
        if not isinstance(message_data, Mapping):
            raise ValueError("Leader CERT missing certificate message")

        message = Message(
            type=RequestType(message_data["type"]),
            view=int(message_data["view"]),
            seq=int(message_data["seq"]),
            digest=str(message_data["digest"]),
        )

        signatures_raw = cert_data.get("signatures", {})
        signatures: Dict[int, bytes] = {}
        for replica_id, sig_hex in signatures_raw.items():
            signatures[int(replica_id)] = bytes.fromhex(sig_hex)

        certificate = AggregatedSignatures(signatures=signatures, message=message)

        return LeaderCERT(
            type=message_type,
            view=int(data["view"]),
            seq=int(data["seq"]),
            digest=str(data["digest"]),
            certificate=certificate,
        )

class ViewChangeHelper:
    @staticmethod
    def _prepare_data_to_dict(data: PrepareData | None) -> dict | None:
        if data is None:
            return None
        client_req_dict: dict | None = None
        if data.clientReq is not None:
            try:
                client_req_dict = ClientRequestHelper.client_request_to_dict(data.clientReq)
            except (TypeError, AttributeError) as e:
                # If clientReq is not a proper ClientRequest, try to handle it
                if isinstance(data.clientReq, dict):
                    client_req_dict = data.clientReq
                else:
                    raise TypeError(
                        f"Failed to serialize clientReq in PrepareData: expected ClientRequest or dict, "
                        f"got {type(data.clientReq)}: {e}"
                    ) from e
        return {
            "view": data.view,
            "seq": data.seq,
            "digest": data.digest,
            "clientReq": client_req_dict,
        }

    @staticmethod
    def _prepare_data_from_dict(payload: Mapping[str, object] | None) -> PrepareData | None:
        if payload is None:
            return None
        client_req_payload = payload.get("clientReq")
        client_req = None
        if client_req_payload is not None:
            client_req = ClientRequestHelper.client_request_from_dict(client_req_payload)
        return PrepareData(
            view=int(payload["view"]),
            seq=int(payload["seq"]),
            digest=str(payload.get("digest") or ""),
            clientReq=client_req,
        )

    @staticmethod
    def _aggregated_signatures_to_dict(agg: AggregatedSignatures | None) -> dict | None:
        if agg is None:
            return None
        message_dict = {
            "type": agg.message.type.value,
            "view": agg.message.view,
            "seq": agg.message.seq,
            "digest": agg.message.digest,
        }
        signatures = {str(replica_id): sig.hex() for replica_id, sig in agg.signatures.items()}
        return {"message": message_dict, "signatures": signatures}

    @staticmethod
    def _aggregated_signatures_from_dict(payload: Mapping[str, object] | None) -> AggregatedSignatures | None:
        if payload is None:
            return None
        message_raw = payload.get("message")
        if not isinstance(message_raw, Mapping):
            raise ValueError("AggregatedSignatures missing 'message'")
        message_type = message_raw.get("type")
        if message_type is None:
            raise ValueError("AggregatedSignatures message missing 'type'")
        try:
            req_type = RequestType(message_type)
        except ValueError as exc:
            raise ValueError(f"Invalid message type in AggregatedSignatures: {message_type}") from exc
        message = Message(
            type=req_type,
            view=int(message_raw["view"]),
            seq=int(message_raw["seq"]),
            digest=str(message_raw.get("digest") or ""),
        )
        signatures_raw = payload.get("signatures", {})
        if not isinstance(signatures_raw, Mapping):
            raise ValueError("AggregatedSignatures 'signatures' must be a mapping")
        signatures: dict[int, bytes] = {}
        for replica_id, sig_value in signatures_raw.items():
            replica_int = int(replica_id)
            if isinstance(sig_value, bytes):
                signatures[replica_int] = sig_value
            elif isinstance(sig_value, str):
                signatures[replica_int] = bytes.fromhex(sig_value) if sig_value else b""
            else:
                signatures[replica_int] = bytes(sig_value)
        return AggregatedSignatures(signatures=signatures, message=message)

    @staticmethod
    def prepared_list_to_dict(entries: Mapping[int, ViewChangePreparedMsg] | None) -> list[dict]:
        if not entries:
            return []
        serialized: list[dict] = []
        for seq, entry in sorted(entries.items()):
            serialized.append(
                {
                    "seq": seq,
                    "preprepare": ViewChangeHelper._prepare_data_to_dict(entry.preprepare),
                    "prepares": ViewChangeHelper._aggregated_signatures_to_dict(entry.prepares),
                }
            )
        return serialized

    @staticmethod
    def prepared_list_from_dict(data: list[Mapping[str, object]]) -> dict[int, ViewChangePreparedMsg]:
        prepared_entries: dict[int, ViewChangePreparedMsg] = {}
        for item in data:
            preprepare = ViewChangeHelper._prepare_data_from_dict(item.get("preprepare"))
            if preprepare is None:
                raise ValueError("VIEW-CHANGE entry missing 'preprepare'")
            seq = int(item.get("seq", preprepare.seq))
            prepares = ViewChangeHelper._aggregated_signatures_from_dict(item.get("prepares"))
            prepared_entries[seq] = ViewChangePreparedMsg(
                preprepare=preprepare,
                prepares=prepares,
            )
        return prepared_entries

    @staticmethod
    def to_dict(info: ViewChangeInfo) -> Dict[str, object]:
        return {
            "type": info.type.value,
            "view": info.view,
            "n": info.n,
            "c": info.c,
            "P": ViewChangeHelper.prepared_list_to_dict(info.P),
            "nodeID": info.nodeID,
            "signature": info.signature.hex(),
        }

    @staticmethod
    def from_dict(data: Mapping[str, object]) -> ViewChangeInfo:
        type_raw = data.get("type")
        if type_raw is None:
            raise ValueError("ViewChangeInfo missing 'type'")
        try:
            message_type = RequestType(type_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid ViewChangeInfo type: {type_raw}") from exc

        prepared_raw = data.get("P", [])
        if not isinstance(prepared_raw, list):
            raise ValueError("ViewChangeInfo 'P' must be a list")

        signature_field = data.get("signature", "")
        if isinstance(signature_field, str):
            signature = bytes.fromhex(signature_field) if signature_field else b""
        elif isinstance(signature_field, bytes):
            signature = signature_field
        else:
            signature = bytes(signature_field)

        return ViewChangeInfo(
            type=message_type,
            view=int(data["view"]),
            n=int(data["n"]),
            c=data.get("c"),
            P=ViewChangeHelper.prepared_list_from_dict(prepared_raw),
            nodeID=int(data["nodeID"]),
            signature=signature,
        )

class NewViewHelper:
    @staticmethod
    def to_dict(payload: NewViewPayload) -> Dict[str, object]:
        return {
            "type": payload.type.value,
            "view": payload.view,
            "V": [ViewChangeHelper.to_dict(vc) for vc in payload.V],
            "O": [LeaderPayloadHelper.to_dict(pp) for pp in payload.O],
            "nodeID": payload.nodeID,
            "signature": payload.signature.hex(),
        }

    @staticmethod
    def from_dict(data: Mapping[str, object]) -> NewViewPayload:
        type_raw = data.get("type")
        if type_raw is None:
            raise ValueError("NewViewPayload missing 'type'")
        try:
            payload_type = RequestType(type_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid NEW-VIEW type: {type_raw}") from exc

        view_changes_raw = data.get("V", [])
        if not isinstance(view_changes_raw, list):
            raise ValueError("NewViewPayload 'V' must be a list")
        view_changes = [ViewChangeHelper.from_dict(item) for item in view_changes_raw]

        preprepares_raw = data.get("O", [])
        if not isinstance(preprepares_raw, list):
            raise ValueError("NewViewPayload 'O' must be a list")
        preprepares = [LeaderPayloadHelper.from_dict(item) for item in preprepares_raw]

        signature_field = data.get("signature", "")
        if isinstance(signature_field, str):
            signature = bytes.fromhex(signature_field) if signature_field else b""
        elif isinstance(signature_field, bytes):
            signature = signature_field
        else:
            signature = bytes(signature_field)

        return NewViewPayload(
            type=payload_type,
            view=int(data["view"]),
            V=view_changes,
            O=preprepares,
            nodeID=int(data["nodeID"]),
            signature=signature,
        )


def should_advance_status(current: LogStatus | None, candidate: LogStatus) -> bool:
    """Return True when candidate represents a higher phase than current."""
    order: dict[LogStatus, int] = {
        LogStatus.X: 0,
        LogStatus.PP: 1,
        LogStatus.P: 2,
        LogStatus.C: 3,
        LogStatus.E: 4,
    }
    if current is None:
        return True
    return order[candidate] > order.get(current, -1)

def parse_transfer_operation(operation: str) -> RequestInfo:
    """
    Parse an operation string like 'transfer(10, A, C)' or 'balance(A)' into a RequestInfo.
    """
    normalized = operation.strip()

    balance_pattern = r"balance\(\s*([A-Za-z])\s*\)"
    balance_match = re.fullmatch(balance_pattern, normalized, flags=re.IGNORECASE)
    if balance_match:
        client_label = balance_match.group(1)
        client_id = ClientRequestHelper.client_str_to_int(client_label)
        return RequestInfo(sender=client_id, receiver=None, amt=None, read_only=True)

    transfer_pattern = r"transfer\(\s*(\d+)\s*,\s*([A-Za-z])\s*,\s*([A-Za-z])\s*\)"
    transfer_match = re.fullmatch(transfer_pattern, normalized, flags=re.IGNORECASE)
    if not transfer_match:
        raise ValueError(f"Unsupported transfer operation format: {operation!r}")

    amount_str, sender_label, receiver_label = transfer_match.groups()
    amount = int(amount_str)
    sender = ClientRequestHelper.client_str_to_int(sender_label)
    receiver = ClientRequestHelper.client_str_to_int(receiver_label)
    return RequestInfo(sender=sender, receiver=receiver, amt=amount, read_only=False)


class ClientReplyHelper:
    @staticmethod
    def to_dict(reply: ClientReply) -> Dict[str, object]:
        payload = {
            "type": reply.type.value,
            "view": reply.view,
            "timeStamp": reply.timeStamp,
            "clientID": reply.clientID,
            "nodeID": reply.nodeID,
            "result": reply.result.value,
            "signature": reply.signature.hex(),
        }
        if reply.value is not None:
            payload["value"] = reply.value
        return payload

    @staticmethod
    def from_dict(data: Mapping[str, object]) -> ClientReply:
        type_raw = data.get("type")
        result_raw = data.get("result")
        if type_raw is None or result_raw is None:
            raise ValueError("Client reply missing required fields")
        reply_type = RequestType(type_raw)
        result = ReplyStatus(result_raw)
        signature_field = data.get("signature", "")
        if isinstance(signature_field, str):
            signature = bytes.fromhex(signature_field) if signature_field else b""
        elif isinstance(signature_field, bytes):
            signature = signature_field
        else:
            signature = bytes(signature_field)
        value = data.get("value")
        if value is not None:
            try:
                parsed_value: int | None = int(value)
            except (TypeError, ValueError):
                parsed_value = None
        else:
            parsed_value = None

        return ClientReply(
            type=reply_type,
            view=int(data["view"]),
            timeStamp=float(data["timeStamp"]),
            clientID=int(data["clientID"]),
            nodeID=int(data["nodeID"]),
            result=result,
            signature=signature,
            value=parsed_value,
        )

    @staticmethod
    def from_payload(payload: Mapping[str, object]) -> ClientReply:
        """
        Convert an RPC reply payload into a ClientReply object. Helps callers avoid
        re-parsing JSON and hex fields outside of this helper module.
        """
        return ClientReplyHelper.from_dict(payload)
