from __future__ import annotations

import csv
import time
from typing import Dict

from client.client import Client
from helper.log_model import ATTACK
from linear_pbft import LinearPBFT
from server.backups import Backup
from server.node import Node

def create_nodes(count: int, starting_port: int = 5000) -> Dict[int, Node]:
    return {
        index: Node(node_id=index, port_number=starting_port + index - 1)
        for index in range(1, count + 1)
    }

def create_clients(count: int, starting_port: int = 6000) -> Dict[int, Client]:
    return {
        index: Client(client_id=index, port_number=starting_port + index - 1)
        for index in range(1, count + 1)
    }

def initialize_balances(clients: Dict[int, Client], nodes: Dict[int, Node]) -> None:
    for client in clients.values():
        client.initialize_on_nodes(nodes.values())

def start_client_servers(clients: Dict[int, Client], host: str = "127.0.0.1") -> None:
    for client in clients.values():
        client.start_server(host)

def start_node_servers(nodes: Dict[int, Node], host: str = "127.0.0.1") -> None:
    for node in nodes.values():
        node.start_server(host)

def stop_node_servers(nodes: Dict[int, Node]) -> None:
    for node in nodes.values():
        node.stop_server()

def stop_client_servers(clients: Dict[int, Client]) -> None:
    for client in clients.values():
        client.stop_server()

def reset_system_state(nodes: Dict[int, Node], clients: Dict[int, Client]) -> None:
    for client in clients.values():
        client.reset_state()
    for node in nodes.values():
        node.reset_state()
    initialize_balances(clients, nodes)
if __name__ == "__main__":
    system_nodes = create_nodes(7)
    start_node_servers(system_nodes)
    clients = create_clients(10)
    start_client_servers(clients)
    reset_system_state(system_nodes, clients)

    for client in clients.values():
        for node in system_nodes.values():
            try:
                node.get_client_balance(client.client_id)
            except Exception as e:
                print(f"  Node {node.node_id}: Error - {e}")

    csv_path = "testcases/CSE535-F25-Project-2-Testcases.csv"
    all_node_ids = [node.node_id for node in system_nodes.values()]
    sets_data: list[dict[str, object]] = []
    current_set: int | None = None
    current_requests: list[tuple[str, ...]] = []
    current_active_nodes: list[int] | None = None
    current_byzantine_nodes: list[int] | None = None
    current_attacks: dict[int, str] | None = None

    def parse_node_list(field: str) -> list[int]:
        parsed_nodes: list[int] = []
        for token in field.strip("[]").split(","):
            cleaned = token.strip()
            if not cleaned:
                continue
            if cleaned.lower().startswith("n"):
                cleaned = cleaned[1:]
            if cleaned:
                parsed_nodes.append(int(cleaned))
        return parsed_nodes

    def parse_attack_map(field: str) -> dict[int, str]:
        trimmed = field.strip().strip("[]")
        if not trimmed:
            return {}
        entries = [token.strip() for token in trimmed.split(";") if token.strip()]
        return {index: value for index, value in enumerate(entries)}

    def parse_dark_target_nodes(entry: str) -> list[int]:
        start = entry.find("(")
        end = entry.find(")", start + 1)
        if start == -1 or end == -1 or end <= start + 1:
            return []
        inside = entry[start + 1 : end]
        return parse_node_list(f"[{inside}]")

    def finalize_current_set(
        set_number: int | None,
        requests: list[tuple[str, ...]],
        active_nodes: list[int] | None,
        byzantine_nodes: list[int] | None,
        attacks: dict[int, str] | None,
    ) -> tuple[
        int | None,
        list[tuple[str, ...]],
        list[int] | None,
        list[int] | None,
        dict[int, str] | None,
    ]:
        if set_number is None:
            return set_number, requests, active_nodes, byzantine_nodes, attacks
        nodes_to_use = active_nodes if active_nodes else all_node_ids[:]
        sets_data.append(
            {
                "set_number": set_number,
                "requests": requests[:],
                "active_nodes": nodes_to_use[:],
                "byzantine_nodes": (byzantine_nodes or [])[:],
                "attacks": (attacks.copy() if attacks else {}),
            }
        )
        return None, [], None, None, None

    with open(csv_path, "r", newline="") as csvfile:
        reader = csv.DictReader(csvfile)
        for row in reader:
            set_field = (row.get("Set Number") or "").strip()
            if set_field:
                if current_set is not None:
                    (
                        current_set,
                        current_requests,
                        current_active_nodes,
                        current_byzantine_nodes,
                        current_attacks,
                    ) = finalize_current_set(
                        current_set,
                        current_requests,
                        current_active_nodes,
                        current_byzantine_nodes,
                        current_attacks,
                    )
                current_set = int(set_field)

            txn_entry = (row.get("Transactions") or "").strip()
            if txn_entry:
                values = [item.strip() for item in txn_entry.strip("()").split(",") if item.strip()]
                if len(values) == 1:
                    current_requests.append((values[0],))
                elif len(values) == 3:
                    current_requests.append((values[0], values[1], int(values[2])))

            live_entry = (row.get("Live") or "").strip()
            if live_entry:
                current_active_nodes = parse_node_list(live_entry)

            byzantine_entry = (row.get("Byzantine") or "").strip()
            if byzantine_entry:
                current_byzantine_nodes = parse_node_list(byzantine_entry)

            attack_entry = (row.get("Attack") or "").strip()
            if attack_entry:
                current_attacks = parse_attack_map(attack_entry)

    (
        current_set,
        current_requests,
        current_active_nodes,
        current_byzantine_nodes,
        current_attacks,
    ) = finalize_current_set(
        current_set,
        current_requests,
        current_active_nodes,
        current_byzantine_nodes,
        current_attacks,
    )

    if not sets_data:
        raise ValueError(f"No sets with transactions found in {csv_path}")

    total_sets = len(sets_data)
    for index, set_info in enumerate(sets_data, start=1):
        if index > 1:
            reset_system_state(system_nodes, clients)

        set_number = set_info["set_number"]
        session_req_list: list[tuple[str, ...]] = set_info["requests"]  # type: ignore[assignment]
        session_active_nodes: list[int] = set_info["active_nodes"]  # type: ignore[assignment]
        session_byzantine_nodes: list[int] = set_info.get("byzantine_nodes", [])  # type: ignore[assignment]
        session_attacks: dict[int, str] = set_info.get("attacks", {})  # type: ignore[assignment]

        if not session_req_list:
            print(f"\nSkipping Set {set_number}: No transactions.")
            continue

        active_set = set(session_active_nodes)
        for node in system_nodes.values():
            node.is_active = node.node_id in active_set

        print(f"\n************** Set {set_number} ***************")
        if session_byzantine_nodes:
            print(f"  Byzantine Nodes : {session_byzantine_nodes}")
        if session_attacks:
            attack_labels = [value for value in session_attacks.values()]
            print(f"  Attack Modes    : {attack_labels}")

        crash_targets: set[int] = set()
        timing_attack_active = False
        dark_targets: set[int] = set()
        sign_attack_active = False

        equivocation_targets: list[int] = []

        for attack_value in session_attacks.values():
            normalized_value = attack_value.strip().lower()
            if normalized_value == ATTACK.CRASH.value:
                crash_targets = set(session_byzantine_nodes)
            elif normalized_value == ATTACK.TIMING.value:
                timing_attack_active = True
            elif ATTACK.IN_DARK.value in normalized_value:
                dark_targets.update(parse_dark_target_nodes(attack_value))
            elif ATTACK.INVALID_SIGNATURE.value.lower() in normalized_value:
                sign_attack_active = True
            elif ATTACK.EQUIVOCATION.value in normalized_value:
                equivocation_targets = parse_dark_target_nodes(attack_value)

        for node in system_nodes.values():
            node.crash = node.node_id in crash_targets
            node.in_dark = node.node_id in dark_targets
            node.in_dark_on = []
            node.sign = False
            node.timing = False
            node.equivocation_nodes = []

        if dark_targets:
            dark_list = list(dark_targets)
            for node_id in session_byzantine_nodes:
                byzantine_node = system_nodes.get(node_id)
                if byzantine_node is not None:
                    byzantine_node.in_dark_on = dark_list[:]

        if sign_attack_active:
            for node_id in session_byzantine_nodes:
                byzantine_node = system_nodes.get(node_id)
                if byzantine_node is not None:
                    byzantine_node.sign = True

        if timing_attack_active:
            for node_id in session_byzantine_nodes:
                byzantine_node = system_nodes.get(node_id)
                if byzantine_node is not None:
                    byzantine_node.timing = True

        linear_pbft = LinearPBFT(system_nodes, clients)
        linear_pbft.update_nodes_status(system_nodes)

        if equivocation_targets:
            leader = linear_pbft.get_leader()
            if leader is not None and leader.node_id in session_byzantine_nodes:
                leader.equivocation_nodes = list(equivocation_targets)

        linear_pbft.dispatch_requests_parallel(session_req_list)

        time.sleep(3)

        print("\n########### Node Logs ###########")
        leader = linear_pbft.get_leader()
        leader.PrintLog(leader.get_logs().values())
        backups: list[Backup] = linear_pbft.get_backups().values()
        for backup in backups:
            backup.PrintLog(backup.get_logs().values())

        print("\n########### Node NewView ###########")
        leader = linear_pbft.get_leader()
        leader.PrintView()

        print("\n########### Log Status ###########")
        leader = linear_pbft.get_leader()
        for log in leader.get_logs().values():
            leader.PrintStatus(log)
        backups: list[Backup] = linear_pbft.get_backups().values()
        for backup in backups:
            for log in backup.get_logs().values():
                backup.PrintStatus(log)

        print("\n########### Node Databases ###########")
        for node in system_nodes.values():
            node.PrintDB()

        if index < total_sets:
            try:
                input("\nPress Enter to process the next set...")
            except KeyboardInterrupt:
                print("\nStopping execution by user request.")
                break

    print("Nodes are running on localhost. They will stop automatically in 5 seconds.")
    try:
        time.sleep(5)
    except KeyboardInterrupt:
        print("\nStopping node servers...")
    finally:
        stop_client_servers(clients)
        stop_node_servers(system_nodes)
