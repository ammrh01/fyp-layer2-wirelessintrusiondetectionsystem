"""
WIDS SENTRY — Flask Backend (FYP 1 MVP)

Links the passive Scapy defender script as a child subprocess:
  - Streams stdout/stderr into an in-memory ring buffer for the dashboard.
  - Exits cleanly if either process (Flask or defender) terminates.
  - Reads/exports/clears the `incidents` table in `wids_forensics.db`.

Usage (requires root/sudo for Scapy monitor mode on wlan0):
  sudo python3 app.py
"""

import atexit
import csv
import io
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections import deque

from flask import Flask, Response, jsonify, send_from_directory

# ---------------------------------------------------------------------------
# Configuration (matches defender_2.py)
# ---------------------------------------------------------------------------
DEFENDER_SCRIPT = "defender.py"   # Change to "defender.py" if needed
DB_NAME = "wids_forensics.db"
INTERFACE_NAME = "wlan0"
THRESHOLD = 20
T_WINDOW = 5                        # seconds
HOST = "127.0.0.1"
PORT = 5000
MAX_LOG_LINES = 300

# Resolve paths relative to this file so it works regardless of cwd
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, DB_NAME)
DEFENDER_PATH = os.path.join(BASE_DIR, DEFENDER_SCRIPT)

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------
app = Flask(__name__)

log_buffer = deque(maxlen=MAX_LOG_LINES)
log_lock = threading.Lock()
defender_proc = None
shutdown_started = False
shutdown_lock = threading.Lock()


def append_log(line: str) -> None:
    """Thread-safe append to the console ring buffer."""
    with log_lock:
        log_buffer.append(line.rstrip("\r\n"))


def init_db_if_missing() -> None:
    """Ensure the SQLite incidents table exists before the API is queried."""
    try:
        conn = sqlite3.connect(DB_PATH)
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
    except sqlite3.Error as exc:
        append_log(f"[app.py] SQLite init error: {exc}")


# ---------------------------------------------------------------------------
# Linked subprocess lifecycle
# ---------------------------------------------------------------------------
def stop_defender() -> None:
    """Terminate the defender child process cleanly if it is still running."""
    global defender_proc
    if defender_proc is not None and defender_proc.poll() is None:
        try:
            defender_proc.terminate()
            defender_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            defender_proc.kill()
        except OSError:
            pass


def trigger_paired_shutdown(reason: str) -> None:
    """Stop both processes if either one exits."""
    global shutdown_started
    with shutdown_lock:
        if shutdown_started:
            return
        shutdown_started = True

    print(f"\n[app.py] {reason} — shutting down both processes...")
    stop_defender()
    # Hard exit so Flask's main loop stops immediately when the child dies
    os._exit(0)


def read_defender_output(proc: subprocess.Popen) -> None:
    """Background daemon thread that reads defender stdout/stderr line by line."""
    try:
        if proc.stdout is not None:
            for raw_line in iter(proc.stdout.readline, ""):
                if not raw_line:
                    break
                append_log(raw_line)
                # Mirror subprocess output to terminal so crashes are visible
                print(f"[defender] {raw_line.rstrip()}", flush=True)
    except Exception as exc:
        append_log(f"[app.py] Stream reader error: {exc}")
        print(f"[app.py] Stream reader error: {exc}", flush=True)
    finally:
        exit_code = proc.wait()
        append_log(f"[app.py] {DEFENDER_SCRIPT} exited (code {exit_code}).")
        if not shutdown_started:
            trigger_paired_shutdown(
                f"{DEFENDER_SCRIPT} terminated (exit code {exit_code})"
            )


def start_defender() -> None:
    """Launch the defender Python script in unbuffered mode as a subprocess."""
    global defender_proc

    if not os.path.isfile(DEFENDER_PATH):
        raise FileNotFoundError(
            f"Defender script not found at: {DEFENDER_PATH}. "
            f"Update DEFENDER_SCRIPT in app.py."
        )

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    defender_proc = subprocess.Popen(
        [sys.executable, "-u", DEFENDER_PATH],
        cwd=BASE_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )

    reader = threading.Thread(
        target=read_defender_output,
        args=(defender_proc,),
        daemon=True,
    )
    reader.start()


def handle_signal(signum, _frame) -> None:
    """Ensure Ctrl+C / SIGTERM terminates the defender subprocess first."""
    trigger_paired_shutdown(f"Received signal {signum}")


atexit.register(stop_defender)
signal.signal(signal.SIGINT, handle_signal)
signal.signal(signal.SIGTERM, handle_signal)


# ---------------------------------------------------------------------------
# Routes — Frontend
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    """Serve the dashboard HTML from templates/index.html or the project root."""
    templates_index = os.path.join(BASE_DIR, "templates", "index.html")
    root_mvp = os.path.join(BASE_DIR, "wids_dashboard_mvp.html")

    if os.path.isfile(templates_index):
        return send_from_directory(os.path.join(BASE_DIR, "templates"), "index.html")
    if os.path.isfile(root_mvp):
        return send_from_directory(BASE_DIR, "wids_dashboard_mvp.html")

    return (
        "Dashboard HTML not found. Place wids_dashboard_mvp.html next to app.py "
        "or save it as templates/index.html.",
        404,
    )


# ---------------------------------------------------------------------------
# Routes — API
# ---------------------------------------------------------------------------
@app.route("/api/logs", methods=["GET"])
def get_logs():
    """Return buffered stdout/stderr lines from the defender subprocess."""
    with log_lock:
        lines = list(log_buffer)

    running = defender_proc is not None and defender_proc.poll() is None
    return jsonify({
        "lines": lines,
        "running": running,
        "pid": defender_proc.pid if defender_proc else None,
        "returncode": defender_proc.poll() if defender_proc else None,
    })


@app.route("/api/logs/clear", methods=["POST"])
def clear_logs():
    """Clear the in-memory console buffer (does not affect SQLite)."""
    with log_lock:
        log_buffer.clear()
    return jsonify({"ok": True})


@app.route("/api/incidents", methods=["GET"])
def get_incidents():
    """Query all rows from wids_forensics.db ordered newest-first."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT incident_id, timestamp, target_bssid, src_mac_address,
                   frame_count, avg_rssi_dbm, alert_status
            FROM incidents
            ORDER BY incident_id DESC
        """)
        rows = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return jsonify({"incidents": rows, "count": len(rows)})
    except sqlite3.Error as exc:
        return jsonify({"error": str(exc), "incidents": [], "count": 0}), 500


@app.route("/api/incidents/export", methods=["GET"])
def export_incidents_csv():
    """Download the incidents table as incidents.csv."""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("""
            SELECT incident_id, timestamp, target_bssid, src_mac_address,
                   frame_count, avg_rssi_dbm, alert_status
            FROM incidents
            ORDER BY incident_id ASC
        """)
        rows = cursor.fetchall()
        conn.close()

        output = io.StringIO()
        writer = csv.writer(output)
        headers = [
            "incident_id", "timestamp", "target_bssid", "src_mac_address",
            "frame_count", "avg_rssi_dbm", "alert_status",
        ]
        writer.writerow(headers)
        for row in rows:
            writer.writerow([row[h] for h in headers])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=incidents.csv"},
        )
    except sqlite3.Error as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/incidents/clear", methods=["POST"])
def clear_incidents():
    """Delete all test rows from the incidents table and reset auto-increment."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM incidents")
        cursor.execute("DELETE FROM sqlite_sequence WHERE name = 'incidents'")
        conn.commit()
        conn.close()
        return jsonify({"ok": True})
    except sqlite3.Error as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/status", methods=["GET"])
def get_status():
    """Return read-only system and hardcoded Telegram configuration status."""
    running = defender_proc is not None and defender_proc.poll() is None
    return jsonify({
        "interface": INTERFACE_NAME,
        "threshold": THRESHOLD,
        "t_window": T_WINDOW,
        "db_name": DB_NAME,
        "defender_script": DEFENDER_SCRIPT,
        "subprocess_running": running,
        "subprocess_pid": defender_proc.pid if defender_proc else None,
        "telegram_status": "Hardcoded · Active",
    })


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    init_db_if_missing()

    try:
        start_defender()
        # Give the subprocess a brief moment to print its startup banner
        time.sleep(0.2)
    except FileNotFoundError as err:
        print(f"[app.py] ERROR: {err}")
        sys.exit(1)

    print(f"[app.py] Started {DEFENDER_SCRIPT} (PID: {defender_proc.pid})")
    print(f"[app.py] Dashboard running at http://{HOST}:{PORT}")

    # use_reloader=False is essential so Flask doesn't launch two defender processes
    app.run(host=HOST, port=PORT, debug=False, use_reloader=False)
