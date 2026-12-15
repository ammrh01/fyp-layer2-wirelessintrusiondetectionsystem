# Attack node firmware

ESP32 firmware that sends deauthentication and disassociation frames at a set
rate. It is the test signal generator for the FYP — the sentry needs something
to detect, and this produces it at known rates so results can be measured
instead of guessed.

Built for the ESP32 DOIT DevKit V1. 2.4 GHz only.

## What it does

- Scans for APs and freezes the list so indices stay stable
- Sniffs for connected clients so you can target a single device
- Floods deauth (subtype 12), disassoc (subtype 10), or both
- Takes a pps rate, a reason code, and an optional frame count
- Counts what it sent and what failed, and reports the real rate

## Requirements

- Arduino IDE 2.x with the `esp32` core installed (built against 3.3.12)
- ESP32 DOIT DevKit V1 or any ESP32-WROOM-32 board
- USB cable

## Setup

### 1. Add the linker flag

The ESP32 core has its own copy of `ieee80211_raw_frame_sanity_check` that
rejects hand-built frames. You have to override it, and the linker needs
`-zmuldefs` to allow the duplicate.

+ Navigate to **esp32** board installation directory.

`C:\Users\<you>\AppData\Local\Arduino15\packages\esp32\hardware\esp32\<version>`

> If it does not exist, ensure you have installed `esp32` via Arduino IDE's Boards Manager

+ Copy the file `platform.local.txt` and paste it into the folder.

+ Restart the IDE.

### 2. Open and setup the .ino file

In Arduino IDE, navigate

`File > Open... > attack-node.ino`

+ At the above tab, click the board selector dropdown and choose `Select other board and port...`.

+ Search for `ESP32 Dev Module` at the boards search bar and choose the corresponding board.

+ At Ports, connect to the COMX serial port (it should have a `(USB)` next to it. If not, ensure your ESP32 board is connected).

### 3. Flash

Select **ESP32 Dev Module** and the right COM port, then upload. Open the serial
monitor at **115200**.

## Commands

Type `help` any time to see this list on the device.

| Command | What it does |
|---|---|
| `scan` | Scan for APs and freeze the list |
| `clients <idx\|BSSID> [secs]` | Sniff clients on an AP, default 10 s |
| `frame <deauth\|disassoc\|both>` | Frame type for the next attacks |
| `attack <idx\|BSSID\|clientMAC> [pps] [reason] [count]` | Start a flood |
| `deauth <target> [pps] [reason] [count]` | Same, but sets frame type to deauth first |
| `disassoc <target> [pps] [reason] [count]` | Same, but sets frame type to disassoc first |
| `stop` | Stop and print a summary |
| `status` | Show state and counters |
| `help` | Print the command list |

Defaults: 20 pps, capped at 500. Reason defaults to 2 for deauth and 8 for
disassoc. Count 0 means run until you type `stop`.

A target can be:

- an **index** from the last `scan` (fast, but breaks if you rescan)
- an **AP MAC** (scans first, so it survives list changes)
- a **client MAC** (unicast, the most reliable form)

## Examples

`scan`

`clients 3 15`

`deauth 3 50 2 200`

+ `deauth 3 50 2 200` means AP index 3, 50 pps, reason 2, 200 frames. The real
rate is printed by `stop`, not the requested pps — write that number down.

`disassoc 3 50 8 200`

`deauth AA:BB:CC:DD:EE:FF 100`

`frame both`

`attack 3 25 2`

`status`

`stop`

## Deauth vs disassoc

Deauth drops both the authentication and the association. The client has to re-authenticate and re-associate, so it is gone longer and it shows up in AP logs. It works on any client past authentication.

Disassoc only drops the association. The client stays authenticated and just re-associates, so recovery is quicker and quieter. It only works on clients that are fully connected — against a half-connected client it does nothing.

Use deauth by default. Use disassoc when you need to show the sentry reacts to the subtype and not just to "a lot of frames". Use `both` when you want to check the sentry keeps the two counters separate.

## Troubleshooting

**Build fails: `multiple definition of ieee80211_raw_frame_sanity_check`**
`platform.local.txt` is missing, in the wrong folder, or named
`platform.local.txt.txt`. Check with file extensions turned on in Explorer.

**Build fails: `target_t was not declared`**
The type block has moved below the `#include` lines. It has to sit above them,
because the IDE inserts generated prototypes right after the last include.

**Every frame fails, `failed` climbs**
Same cause as above at runtime — the `-zmuldefs` flag is not reaching the
linker. Recheck step 1 and do a full rebuild after restarting the IDE.

**`set_channel` warning, attack aborts**
The radio would not move to the target channel. Usually a stale scan. Run
`scan` again and retry, or power-cycle the board.

**`clients` finds nobody**
The AP is idle. Ping something through it, or disconnect and reconnect a device,
then retry. It only sees stations that transmit.

**Nothing is detected on the sentry**
Both devices must be on the same channel. Check the channel in the target line
and pin the sentry to it.

## Limits

- 2.4 GHz only
- Broadcast frames are ignored by some clients; unicast to a station MAC is
  more reliable
- Scan and `clients` block and drop frames while they run
- Rates above about 400 pps are not reached in practice — read `status`, do not
  trust the number you asked for
- Clients with PMF (802.11w) still drop but reconnect fast, so floods look
  weaker against them
- The onboard LED on GPIO2 lights while attacking; nothing else is wired up yet

## Reference

- Deauth: management frame, subtype 12
- Disassoc: management frame, subtype 10
- Common reasons: 2 previous auth no longer valid, 7 class 3 frame from
  nonassociated STA, 8 sending STA is leaving BSS