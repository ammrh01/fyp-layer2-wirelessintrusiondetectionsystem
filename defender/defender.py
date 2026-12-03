import time
from scapy.all import sniff
from scapy.layers.dot11 import Dot11

# Configuration variables
THRESHOLD = 20
T_WINDOW = 5  # seconds
INTERFACE_NAME = "wlan0"

# List to keep track of deauth packet timestamps
DEAUTH_TIMESTAMPS = []

def detect_deauth(packet):
    global deauth_timestamps

    # Check if the packet has an 802.11 (Wi-Fi) layer
    if packet.haslayer(Dot11):
        # Type 0 = Management frame, Subtype 12 = Deauthentication
        if packet.type == 0 and packet.subtype == 12:
            current_time = time.time()

            # Add current packet's timestamp to our list
            DEAUTH_TIMESTAMPS.append(current_time)

            # Remove timestamps that are older than our time window (t_window)
            DEAUTH_TIMESTAMPS = [
                t for t in DEAUTH_TIMESTAMPS if current_time - t <= T_WINDOW
            ]

            COUNT = len(DEAUTH_TIMESTAMPS)

            print(
                f"[!] Deauth Packet Detected | Current window count: {COUNT}/{THRESHOLD}"
            )

            # Check if count meets or exceeds threshold within the time window
            if COUNT >= THRESHOLD:
                print(
                    f"\n[ALERT] Potential Deauth Attack Detected! {COUNT} packets in {T_WINDOW} seconds!"
                )
                print(f"    Target/Receiver: {packet.addr1}")
                print(f"    Source/Sender:    {packet.addr2}")
                print(f"    BSSID:            {packet.addr3}")
                print("-" * 40)
                # Optional: clear timestamps after alert to avoid spamming alerts every single packet
                deauth_timestamps.clear()


# Start sniffing. Change "wlan0mon" to your monitor-mode interface.
print("Listening for Deauth packets... (Press Ctrl+C to stop)")
sniff(iface=INTERFACE_NAME, prn=detect_deauth, store=False)
