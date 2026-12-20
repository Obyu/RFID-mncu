"""Jembatan Arduino Uno / Wokwi (USB serial) -> backend E-Logbook.
Membaca baris 'EVENT:...' yang memuat UID, mengirim ke POST /api/v1/tap,
lalu menulis balasan 'RESP:<action>,<led>' kembali ke Arduino.
Contoh: python serial_bridge.py --port COM3        (Linux: /dev/ttyUSB0)
"""
import argparse, os, re, time
import requests, serial

# Format baris dari firmware belum final: sesuaikan regex ini dengan tim mesin.
# Contoh yang cocok: "EVENT:04A1B2C3", "EVENT:TAP,UID=04A1B2C3"
UID_RE = re.compile(r"^EVENT:.*?([0-9A-Fa-f]{8,20})\s*$")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--url", default=os.getenv("API_URL", "http://localhost:8000"))
    ap.add_argument("--device", default=os.getenv("DEVICE_CODE", "GATE-IN-01"))
    a = ap.parse_args()
    key = os.getenv("DEVICE_KEY", "ganti-key-mesin")
    while True:
        try:
            with serial.Serial(a.port, a.baud, timeout=1) as ser:
                print("Terhubung ke", a.port)
                while True:
                    m = UID_RE.match(ser.readline().decode(errors="ignore").strip())
                    if not m:
                        continue
                    uid = m.group(1).upper()
                    try:
                        r = requests.post(f"{a.url}/api/v1/tap", json={"device_code": a.device, "uid": uid},
                                          headers={"X-Device-Key": key}, timeout=3)
                        d = r.json() if r.ok else {"action": "error", "led": "red"}
                    except requests.RequestException:
                        d = {"action": "error", "led": "red"}
                    ser.write(f"RESP:{d.get('action')},{d.get('led')}\n".encode())
                    print(uid, d.get("action"), d.get("nama", ""), d.get("plat", ""))
        except serial.SerialException as e:
            print("Serial terputus:", e, "- mencoba lagi 3 detik")
            time.sleep(3)

if __name__ == "__main__":
    main()
