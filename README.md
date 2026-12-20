
# E-Logbook Parkir RFID

Sistem pencatatan keluar-masuk kendaraan civitas dan tamu kampus menggunakan RFID.

**Ruang lingkup:** website dan backend. Tidak mencakup firmware Arduino, saldo, tarif parkir, STNK, atau palang otomatis.

## Teknologi

- Python 3.12+
- FastAPI
- SQLAlchemy 2
- SQLite untuk pengembangan lokal
- PostgreSQL untuk deployment
- HTML, CSS, JavaScript
- WebSocket untuk pembaruan aktivitas secara real-time
- Docker Compose

## Struktur Proyek

```text
RFID-mncu/
├── app/
│   ├── main.py
│   └── static/
│       ├── pos.html
│       ├── admin.html
│       └── portal.html
├── tests/
│   └── test_tap.py
├── bridge/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## Menjalankan Secara Lokal

Buat virtual environment dan instal dependensi:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Jalankan aplikasi:

```bash
uvicorn app.main:app --reload
```

Database lokal menggunakan SQLite (`elogbook.db`).

## Menjalankan dengan Docker

Salin konfigurasi environment:

```bash
cp .env.example .env
```

Isi seluruh nilai rahasia dalam `.env`, termasuk:

- `DEVICE_KEY`
- `ADMIN_PW`
- `SATPAM_PW`
- `DB_PASSWORD`

Jalankan:

```bash
docker compose up -d --build
```

Periksa container:

```bash
docker compose ps
```

Catatan: `ADMIN_PW` dan `SATPAM_PW` digunakan saat akun awal dibuat pada database yang masih kosong. Mengubah environment variable tidak otomatis mengganti password akun yang sudah tersimpan.

## Halaman Website

| Halaman | Fungsi |
|---|---|
| `/pos` | Operasional satpam, RFID, tamu, lupa kartu, force checkout, dan riwayat |
| `/admin` | Pengelolaan civitas dan verifikasi |
| `/portal` | Pendaftaran mandiri dan pemeriksaan status |
| `/docs` | Dokumentasi API FastAPI |

## API Mesin RFID

Endpoint:

`POST /api/v1/tap`

Header:

`X-Device-Key: nilai_DEVICE_KEY`

Body:

```json
{
  "device_code": "POS-01",
  "uid": "04A1B2C3"
}
```

Respons berisi `action`, `reason`, `led`, identitas pengguna, waktu, dan informasi LCD (`l1`, `l2`, `l3`).

Kontrak endpoint ini dipertahankan untuk integrasi dengan tim mesin.

## Endpoint Utama

| Endpoint | Kegunaan |
|---|---|
| `POST /api/v1/tap` | Tap RFID |
| `POST /api/v1/lupa-kartu` | Transaksi tanpa kartu |
| `POST /api/v1/tamu` | Pencatatan tamu |
| `POST /api/v1/force-checkout` | Paksa keluar |
| `GET /api/v1/log` | Riwayat parkir |
| `GET /api/v1/stats` | Statistik parkir |
| `GET /api/v1/log.csv` | Unduh riwayat CSV |
| `/api/v1/admin/pengguna` | Pengelolaan civitas |
| `/api/v1/portal/daftar` | Pendaftaran mandiri |
| `/api/v1/portal/status` | Pemeriksaan status pendaftaran |

## Keamanan

- HTTP Basic untuk akses POS dan Admin.
- Password disimpan menggunakan PBKDF2-HMAC-SHA256 dengan salt acak.
- Hash password lama dimigrasikan saat login berhasil.
- Mesin menggunakan `DEVICE_KEY`.
- WebSocket `/ws` menggunakan tiket autentikasi sekali pakai.
- Tiket WebSocket berlaku 30 detik.
- Deployment produksi harus menggunakan HTTPS/WSS.

Penyimpanan tiket WebSocket saat ini menggunakan memori proses dan ditujukan untuk satu worker Uvicorn.

## Pengujian Otomatis

Instal alat pengujian:

```bash
pip install pytest httpx
```

Jalankan seluruh pengujian:

```bash
python -m pytest -v
```

Pengujian menggunakan SQLite sementara agar tidak mengubah database utama.

## Catatan Integrasi Mesin

Komunikasi mesin RFID perlu diselaraskan dengan tim perangkat keras, termasuk:

- Format UID RFID.
- `device_code`.
- `DEVICE_KEY`.
- Respons aksi masuk, keluar, dan ditolak.

Folder `bridge/` merupakan komponen prototipe terpisah dari website/backend.
