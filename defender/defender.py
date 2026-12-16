import os
import sqlite3
import time
from datetime import datetime
import requests
from scapy.all import sniff
from scapy.layers.dot11 import Dot11, RadioTap

# Configuration variables
INTERFACE_NAME = "wlan0"
THRESHOLD = 20
T_WINDOW = 5  # seconds
DB_NAME = "wids_forensics.db"

TG_BTOKEN = os.getenv("TG_BTOKEN", "9043221339:AAGzqzC2KcB7PrYdNjOkTKdEGwrh9YH2dVI")
TG_CID = os.getenv("TG_CID", "936636471")

# Sliding window list storing tuples: (timestamp, rssi_dbm, frame_type)
WINDOW_EVENTS = []

def init_db():
    """Create the SQLite database and incidents table if they do not exist."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL,
            target_bssid TEXT NOT NULL,
            src_mac_address TEXT NOT NULL,
            frame_count INTEGER NOT NULL,
            avg_rssi_dbm REAL NOT NULL,
            alert_status TEXT NOT NULL
            )
    """)
    conn.commit()
    conn.close()

def log_incident(timestamp_str, target_bssid, src_mac_address, frame_count, avg_rssi_dbm, alert_status="PENDING_TELEGRAM"):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO incidents (
            timestamp,
            target_bssid,
            src_mac_address,
            frame_count,
            avg_rssi_dbm,
            alert_status    
        )
        VALUES (?, ?, ?, ?, ? ,?)
    """, (
        timestamp_str,
        target_bssid or "UNKNOWN",
        src_mac_address or "UNKNOWN",
        frame_count,
        avg_rssi_dbm if avg_rssi_dbm is not None else 0.0,
        alert_status
    ))

    conn.commit()
    incident_id = cursor.lastrowid
    conn.close()
    return incident_id

def update_alert_status(incident_id, status):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE incidents SET alert_status = ? WHERE incident_id = ?",
        (status, incident_id)
    )
    conn.commit()
    conn.close()

def send_telegram_alert(incident_id, timestamp_str, target_bssid, src_mac_address,
                        target_client, frame_count, deauth_cnt, disassoc_cnt, avg_rssi):
    url = f"https://api.telegram.org/bot{TG_BTOKEN}/sendMessage"
    message_text = (
        f"<b>[INTRUSION ALERT #{incident_id}] Layer-2 DoS Flood Detected</b>\n\n"
        f"<b>TIMESTAMP:</b> {timestamp_str}\n"
        f"<b>RATE: </b> {frame_count} frames in {T_WINDOW}s "
        f"({deauth_cnt} Deauth, {disassoc_cnt} Disassoc)\n"
        f"<b>Target BSSID:</b> <code>{target_bssid or 'UNKNOWN'}</code>\n"
        f"<b>Spoofed Source:</b> <code>{src_mac_address or 'UNKNOWN'}</code>\n"
        f"<b>Target Client:</b> <code>{target_client or 'BROADCAST'}</code>\n"
        f"<b>Avg Signal RSSI:</b> {avg_rssi}"
    )

    payload = {
        "chat_id": TG_CID,
        "text": message_text,
        "parse_mode": "HTML"
    }

    try:
        response = requests.post(url, json=payload, timeout=5)
        result = response.json()
        if response.status_code == 200 and result.get("ok"):
            return "SENT"
        print(f"[!] Telegram API rejected message: {result.get('description', 'Unknown error')}")
        return "FAILED_TO_SEND"
    except requests.RequestException as exc:
        print(f"[!] Telegram network error: {exc}")
        return "FAILED"

def extract_rssi(packet):
    if packet.haslayer(RadioTap):
        rssi = getattr(packet[RadioTap], "dBm_AntSignal", None)
        if rssi is not None:
            return int(rssi)
    return None

def detect_mgmt_flood(packet):
    global WINDOW_EVENTS

    if packet.haslayer(Dot11):
        # Type 0 = Management frame
        # Subtype: 10 = Disassociation | Subtype: 12 = Deauthentication
        if packet.type == 0 and packet.subtype in (10, 12):
            current_time = time.time()
            frame_type = "DEAUTH" if packet.subtype == 12 else "DISASSOC"
            rssi = extract_rssi(packet)

            # Add current packet's timestamp to our list
            WINDOW_EVENTS.append((current_time, rssi, frame_type))

            # Remove timestamps that are older than our time window (t_window)
            WINDOW_EVENTS = [
                t for t in WINDOW_EVENTS if current_time - t[0] <= T_WINDOW
            ]

            COUNT = len(WINDOW_EVENTS)
            RSSI_DISPLAY = f"{rssi} dBm" if rssi is not None else "N/A"

            print(
                f"[!] {frame_type} Frame | RSSI: {RSSI_DISPLAY} | "
                f"Window: {COUNT}/{THRESHOLD}"
            )

            # Check if count meets or exceeds threshold within the time window
            if COUNT >= THRESHOLD:
                valid_rssi = [t[1] for t in WINDOW_EVENTS if t[1] is not None]

                AVG_RSSI = (
                    round(sum(valid_rssi) / len(valid_rssi), 2)
                    if valid_rssi
                    else None
                )

                avg_rssi_display = (
                    f"{AVG_RSSI} dBm" if AVG_RSSI is not None else "N/A"
                )

                DEAUTH_CNT = sum(1 for t in WINDOW_EVENTS if t[2] == "DEAUTH")
                DISASSOC_CNT = sum(1 for t in WINDOW_EVENTS if t[2] == "DISASSOC")

                timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                target_bssid = packet.addr3
                src_mac_address = packet.addr2
                target_client = packet.addr1

                incident_id = log_incident(
                    timestamp_str = timestamp_str,
                    target_bssid=target_bssid,
                    src_mac_address=src_mac_address,
                    frame_count=COUNT,
                    avg_rssi_dbm=AVG_RSSI,
                    alert_status="PENDING"
                )

                alert_status = send_telegram_alert(
                    incident_id=incident_id,
                    timestamp_str = timestamp_str,
                    target_bssid=target_bssid,
                    src_mac_address=src_mac_address,
                    target_client=target_client,
                    frame_count=COUNT,
                    deauth_cnt=DEAUTH_CNT,
                    disassoc_cnt=DISASSOC_CNT,
                    avg_rssi=avg_rssi_display
                )
                update_alert_status(incident_id, alert_status)

                print("\n" + "-" * 50)

                print(
                    f"[ALERT] Layer-2 DoS Flood Detected: "
                    f"({COUNT} frames in {T_WINDOW}s)"
                )
                print(f"    Breakdown:           {DEAUTH_CNT} Deauth | {DISASSOC_CNT} Disassoc")
                print(f"    Target/Receiver:     {packet.addr1}")
                print(f"    Source/Sender:       {packet.addr3}")
                print(f"    Target BSSID:        {target_bssid}")
                print(f"    Average Signal RSSI: {avg_rssi_display}")
                print(f"    Database logged to   {DB_NAME}, ID: {incident_id}")
                print(f"    Telegram alerted,    {alert_status} ")
                print("-" * 50 + "\n")
                # Optional: clear timestamps after alert to avoid spamming alerts every single packet
                WINDOW_EVENTS.clear()


if __name__ == "__main__":
    init_db()
    print(f"Database initialized ({DB_NAME})")
    print(f"Listening for Deauth (12) & Disassoc (10) frames on {INTERFACE_NAME}...")
    print("Press Ctrl+C to stop.\n")
    sniff(
        iface=INTERFACE_NAME,
        filter="type mgt subtype deauth or type mgt subtype disassoc",
        prn=detect_mgmt_flood,
        store=False)