import time
from scapy.all import sniff
from scapy.layers.dot11 import Dot11, RadioTap

# Configuration variables
INTERFACE_NAME = "wlan0"
THRESHOLD = 20
T_WINDOW = 5  # seconds

# Sliding window list storing tuples: (timestamp, rssi_dbm, frame_type)
WINDOW_EVENTS = []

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

                print("\n" + "-" * 50)

                print(
                    f"[ALERT] Layer-2 DoS Flood Detected: "
                    f"({COUNT} frames in {T_WINDOW}s)"
                )
                print(f"    Breakdown:           {DEAUTH_CNT} Deauth | {DISASSOC_CNT} Disassoc")
                print(f"    Target/Receiver:     {packet.addr1}")
                print(f"    Source/Sender:       {packet.addr3}")
                print(f"    Average Signal RSSI: {avg_rssi_display}")
                print("-" * 50 + "\n")
                # Optional: clear timestamps after alert to avoid spamming alerts every single packet
                WINDOW_EVENTS.clear()


if __name__ == "__main__":
    print(f"Listening for Deauth (12) & Disassoc (10) frames on {INTERFACE_NAME}...")
    print("Press Ctrl+C to stop.\n")
    sniff(
        iface=INTERFACE_NAME,
        filter="type mgt subtype deauth or type mgt subtype disassoc",
        prn=detect_mgmt_flood,
        store=False)