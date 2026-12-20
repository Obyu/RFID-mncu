# E-Logbook Parkir RFID

Pencatatan keluar-masuk kampus (tanpa saldo, tarif, atau palang). Satu KTM + satu plat nomor = satu data civitas.

## Jalankan (Docker + PostgreSQL)
    cp .env.example .env     # lalu ganti semua nilainya
    docker compose up -d --build

## Jalankan tanpa Docker (SQLite)
    pip install -r requirements.txt
    uvicorn app.main:app --host 0.0.0.0 --port 8000

Akun awal: `admin` / `admin123`, `satpam` / `satpam123` (ganti lewat `ADMIN_PW`, `SATPAM_PW`).

## Halaman
- `/pos` satpam: input RFID, banner plat, F2 tamu, F4 lupa kartu, force checkout, CSV hari ini
- `/admin` admin: daftar civitas, taut UID, antrean verifikasi portal
- `/portal` civitas: daftar mandiri (plat + NIM/NIP) dan cek status verifikasi

## API untuk mesin
`POST /api/v1/tap` dengan header `X-Device-Key` (nilai `DEVICE_KEY`) dan body `{"device_code":"GATE-IN-01","uid":"04A1B2C3"}`.
Balasan: `action` (check_in / check_out / deny), `led`, `l1`..`l3` untuk LCD. Dokumentasi interaktif: `/docs`.

## Belum ada
Unggah foto STNK, kelola akun petugas lewat web, pengamanan WebSocket `/ws`, anti-spam pendaftaran portal.

## Jembatan mesin prototipe (Arduino Uno / Wokwi via USB)
    cd bridge && pip install -r requirements.txt
    DEVICE_KEY=<sama dengan server> python serial_bridge.py --port COM3
Format baris `EVENT:...` dan balasan `RESP:<action>,<led>` perlu disepakati dengan tim mesin.
