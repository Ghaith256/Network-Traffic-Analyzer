import sqlite3

from config import (
    DB_PATH,
    DB_TIMEOUT_SECONDS,
    MAX_DB_PACKETS,
    MAX_DB_FLOWS,
    MAX_DB_ALERTS,
)


def get_connection():
    connection = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT_SECONDS)

    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL;")
    except Exception:
        connection.close()
        raise

    return connection


def rows_to_dicts(rows: list) -> list:
    result = []

    for row in rows:
        result.append(dict(row))

    return result


def init_database():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                ts REAL,
                packet_size INTEGER,
                src_mac TEXT,
                dst_mac TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                protocol TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                tcp_seq INTEGER,
                tcp_ack INTEGER,
                tcp_data_offset INTEGER,
                tcp_reserved INTEGER,
                tcp_flags TEXT,
                tcp_window INTEGER,
                tcp_checksum INTEGER,
                tcp_urgent_pointer INTEGER,
                tcp_options TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                packet_count INTEGER,
                byte_count INTEGER,
                start_time REAL,
                last_time REAL,
                duration REAL,
                tcp_flags TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT,
                source TEXT,
                time REAL,
                detail TEXT
            )
        """)

        connection.commit()

    finally:
        connection.close()


def prune_packets(connection):
    connection.execute(
        """
        DELETE FROM packets
        WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM packets) - ?
        """,
        (MAX_DB_PACKETS,),
    )


def prune_flows(connection):
    connection.execute(
        """
        DELETE FROM flows
        WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM flows) - ?
        """,
        (MAX_DB_FLOWS,),
    )


def prune_alerts(connection):
    connection.execute(
        """
        DELETE FROM alerts
        WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM alerts) - ?
        """,
        (MAX_DB_ALERTS,),
    )


def insert_packets(packet_list: list) -> int:
    if len(packet_list) == 0:
        return 0

    rows = []

    for packet in packet_list:
        rows.append((
            packet.get("timestamp"),
            packet.get("ts"),
            packet.get("packet_size"),
            packet.get("src_mac"),
            packet.get("dst_mac"),
            packet.get("src_ip"),
            packet.get("dst_ip"),
            packet.get("protocol"),
            packet.get("src_port"),
            packet.get("dst_port"),
            packet.get("tcp_seq"),
            packet.get("tcp_ack"),
            packet.get("tcp_data_offset"),
            packet.get("tcp_reserved"),
            packet.get("tcp_flags"),
            packet.get("tcp_window"),
            packet.get("tcp_checksum"),
            packet.get("tcp_urgent_pointer"),
            packet.get("tcp_options"),
        ))

    connection = get_connection()

    try:
        connection.executemany(
            """
            INSERT INTO packets (
                timestamp, ts, packet_size, src_mac, dst_mac, src_ip, dst_ip,
                protocol, src_port, dst_port, tcp_seq, tcp_ack,
                tcp_data_offset, tcp_reserved, tcp_flags, tcp_window,
                tcp_checksum, tcp_urgent_pointer, tcp_options
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        prune_packets(connection)
        connection.commit()

    finally:
        connection.close()

    return len(rows)


def insert_flows(flow_list: list) -> int:
    if len(flow_list) == 0:
        return 0

    rows = []

    for flow in flow_list:
        rows.append((
            flow.get("src_ip"),
            flow.get("dst_ip"),
            flow.get("src_port"),
            flow.get("dst_port"),
            flow.get("protocol"),
            flow.get("packet_count"),
            flow.get("byte_count"),
            flow.get("start_time"),
            flow.get("last_time"),
            flow.get("duration"),
            flow.get("tcp_flags"),
        ))

    connection = get_connection()

    try:
        connection.executemany(
            """
            INSERT INTO flows (
                src_ip, dst_ip, src_port, dst_port, protocol, packet_count,
                byte_count, start_time, last_time, duration, tcp_flags
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        prune_flows(connection)
        connection.commit()

    finally:
        connection.close()

    return len(rows)


def insert_alerts(alert_list: list) -> int:
    if len(alert_list) == 0:
        return 0

    rows = []

    for alert in alert_list:
        rows.append((
            alert.get("type"),
            alert.get("source"),
            alert.get("time"),
            alert.get("detail"),
        ))

    connection = get_connection()

    try:
        connection.executemany(
            """
            INSERT INTO alerts (type, source, time, detail)
            VALUES (?, ?, ?, ?)
            """,
            rows,
        )
        prune_alerts(connection)
        connection.commit()

    finally:
        connection.close()

    return len(rows)


def get_recent_packets(limit: int) -> list:
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT timestamp, ts, packet_size, src_mac, dst_mac, src_ip,
                   dst_ip, protocol, src_port, dst_port, tcp_seq, tcp_ack,
                   tcp_data_offset, tcp_reserved, tcp_flags, tcp_window,
                   tcp_checksum, tcp_urgent_pointer, tcp_options
            FROM packets
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()

    finally:
        connection.close()

    return rows_to_dicts(rows)


def get_recent_flows(limit: int) -> list:
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT src_ip, dst_ip, src_port, dst_port, protocol,
                   packet_count, byte_count, start_time, last_time, duration,
                   tcp_flags
            FROM flows
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()

    finally:
        connection.close()

    return rows_to_dicts(rows)


def get_recent_alerts(limit: int) -> list:
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT type, source, time, detail
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()

    finally:
        connection.close()

    return rows_to_dicts(rows)
