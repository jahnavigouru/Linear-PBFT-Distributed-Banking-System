from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

class ATTACK(Enum):
    INVALID_SIGNATURE = "sign"
    CRASH = "crash"
    IN_DARK = "dark"
    TIMING = "time"
    EQUIVOCATION = "equivocation"

class LogStatus(Enum):
    PP = "PRE-PREPARED"
    P = "PREPARED"
    C = "COMMITTED"
    E = "EXECUTED"
    X = "NO-STATUS"

class RequestType(Enum):
    REQUEST = "REQUEST"
    REPLY = "REPLY"
    PREPREPARE = "PRE-PREPARED"
    PREPARED = "PREPARED"
    COMMIT = "COMMIT"
    PREPARECERT = "PREPARE-CERT"
    COMMITCERT = "COMMIT-CERT"
    VIEWCHANGE = "VIEW-CHANGE"
    NEWVIEW = "NEW-VIEW"

class ReplyStatus(Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"

@dataclass
class RequestInfo:
    sender: int
    receiver: int | None
    amt: int | None
    read_only: bool = False

@dataclass
class ClientRequest:
    type: RequestType
    operation: str
    timeStamp: float
    senderID: int
    signature: bytes = b""

@dataclass
class ClientReply:
    type: RequestType
    view: int
    timeStamp: float
    clientID: int
    nodeID: int
    result: ReplyStatus
    signature: bytes = b""
    value: int | None = None

@dataclass
class Message:
    type: RequestType
    view: int
    seq: int
    digest: str

@dataclass
class AggregatedSignatures:
    signatures: dict[int, bytes]
    message: Message 

@dataclass
class LogEntry:
    status: LogStatus
    view: int
    seq: int
    digest: str
    clientReq: ClientRequest
    leaderSignature: bytes 
    prepareCertificate: AggregatedSignatures | None = None
    commitCertificate: AggregatedSignatures | None = None
    fromNewView: bool = False

@dataclass
class LeaderPayload:
    type: RequestType
    leaderID: int
    view: int
    seq: int
    digest: str
    clientReq: ClientRequest | None
    signature: bytes

@dataclass
class LeaderCERT:
    type: RequestType
    view: int
    seq: int
    digest: str
    certificate: AggregatedSignatures

@dataclass
class BackupPayload:
    type: RequestType
    nodeID: int
    view: int
    seq: int
    digest: str
    signature: bytes

@dataclass
class PrepareData:
    view: int
    seq: int
    digest: str
    clientReq: ClientRequest | None = None

@dataclass
class ViewChangePreparedMsg:
    preprepare: PrepareData
    prepares: AggregatedSignatures | None = None

@dataclass
class ViewChangeInfo:
    type: RequestType
    view: int
    n: int 
    c: list | None
    P: dict[int, ViewChangePreparedMsg]
    nodeID: int
    signature: bytes

@dataclass
class NewViewPayload:
    type: RequestType
    view: int
    V: list[ViewChangeInfo] 
    O: list[LeaderPayload]
    nodeID: int
    signature: bytes
