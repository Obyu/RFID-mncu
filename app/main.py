"""E-Logbook Parkir RFID (tanpa saldo/tarif, KTM + plat jadi satu data).
Jalankan: uvicorn main:app --host 0.0.0.0 --port 8000
"""
import base64, binascii, csv, hashlib, io, os, re, secrets
import asyncio
import time as clock
from threading import Lock
from contextlib import asynccontextmanager
from datetime import date, datetime, time
from typing import Literal
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import ForeignKey, String, create_engine, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

load_dotenv()

# PostgreSQL: DATABASE_URL=postgresql+psycopg://user:pw@host/db
DB_URL = os.getenv("DATABASE_URL", "sqlite:///./elogbook.db")
DEVICE_KEY = os.getenv("DEVICE_KEY", "ganti-key-mesin")
OVERSTAY_JAM = 12
engine = create_engine(DB_URL, connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(engine, expire_on_commit=False)
STATIC = os.path.join(os.path.dirname(__file__), "static")


# ---------- Model ----------
class Base(DeclarativeBase): pass

class Pengguna(Base):  # 1 baris = 1 KTM + 1 plat nomor
    __tablename__ = "pengguna"
    id: Mapped[int] = mapped_column(primary_key=True)
    uid_rfid: Mapped[str | None] = mapped_column(String(32), unique=True)
    peran: Mapped[str] = mapped_column(String(20))
    nama: Mapped[str] = mapped_column(String(120))
    nomor_induk: Mapped[str | None] = mapped_column(String(30))  # NIM / NIDN / NIP
    plat_nomor: Mapped[str] = mapped_column(String(15), unique=True)
    jenis: Mapped[str] = mapped_column(String(10), default="MOTOR")
    aktif: Mapped[bool] = mapped_column(default=True)
    status_verifikasi: Mapped[str] = mapped_column(String(15), default="DISETUJUI")  # MENUNGGU / DISETUJUI / DITOLAK
    catatan_admin: Mapped[str | None] = mapped_column(String(200))

class Log(Base):  # snapshot nama + plat disimpan di log agar riwayat tidak berubah
    __tablename__ = "log_parkir"
    id: Mapped[int] = mapped_column(primary_key=True)
    pengguna_id: Mapped[int | None] = mapped_column(ForeignKey("pengguna.id"))
    tipe: Mapped[str] = mapped_column(String(10))  # CIVITAS / TAMU
    nama: Mapped[str] = mapped_column(String(120))
    peran: Mapped[str | None] = mapped_column(String(20))
    uid: Mapped[str | None] = mapped_column(String(32))
    plat: Mapped[str | None] = mapped_column(String(15), index=True)
    jenis: Mapped[str | None] = mapped_column(String(10))
    keperluan: Mapped[str | None] = mapped_column(String(200))
    metode: Mapped[str] = mapped_column(String(15))  # TAP / LUPA_KARTU / TAMU / FORCE
    status: Mapped[str] = mapped_column(String(10), index=True)  # DI_DALAM / SELESAI / DITOLAK
    masuk: Mapped[datetime]
    keluar: Mapped[datetime | None]
    petugas_keluar: Mapped[str | None] = mapped_column(String(50))
    catatan: Mapped[str | None] = mapped_column(String(200))
    device: Mapped[str | None] = mapped_column(String(30))

class Petugas(Base):
    __tablename__ = "petugas"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    password_hash: Mapped[str]
    nama: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))  # SATPAM / ADMIN_IT
    aktif: Mapped[bool] = mapped_column(default=True)


# ---------- Helper ----------

PASSWORD_ITERATIONS = 600_000


def hp(password: str) -> str:
    """Membuat hash password dengan salt acak."""
    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_ITERATIONS,
    )

    salt_text = base64.urlsafe_b64encode(salt).decode().rstrip("=")
    digest_text = base64.urlsafe_b64encode(digest).decode().rstrip("=")

    return (
        f"pbkdf2_sha256${PASSWORD_ITERATIONS}"
        f"${salt_text}${digest_text}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Memeriksa hash baru dan mendukung hash lama untuk migrasi."""

    if not stored_hash:
        return False

    # Format hash baru.
    if stored_hash.startswith("pbkdf2_sha256$"):
        try:
            scheme, iterations_text, salt_text, digest_text = (
                stored_hash.split("$")
            )

            if scheme != "pbkdf2_sha256":
                return False

            iterations = int(iterations_text)

            if not 100_000 <= iterations <= 2_000_000:
                return False

            salt = base64.urlsafe_b64decode(
                salt_text + "=" * (-len(salt_text) % 4)
            )

            expected = base64.urlsafe_b64decode(
                digest_text + "=" * (-len(digest_text) % 4)
            )

            actual = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                iterations,
            )

            return secrets.compare_digest(actual, expected)

        except (ValueError, TypeError, binascii.Error):
            return False

    # Format lama: salt statis b"elogbook", 100.000 iterasi.
    legacy_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        b"elogbook",
        100_000,
    ).hex()

    return secrets.compare_digest(stored_hash, legacy_hash)


def cek_uid(x):
    if x is None or x.strip() == "": return None
    x = x.strip().upper()
    if not re.fullmatch(r"[0-9A-F]{8,20}", x): raise ValueError("UID harus heksadesimal 8-20 karakter")
    return x

def cek_plat(x):
    x = re.sub(r"\s+", "", x).upper()
    if not re.fullmatch(r"[A-Z]{1,2}\d{1,4}[A-Z]{0,3}", x): raise ValueError("Format plat tidak valid, contoh: B 1122 RNW")
    return x

def fmt_plat(p):
    m = re.fullmatch(r"([A-Z]{1,2})(\d{1,4})([A-Z]{0,3})", p or "")
    return " ".join(g for g in m.groups() if g) if m else (p or "")

def get_db():
    with SessionLocal() as db: yield db

basic = HTTPBasic()
def login(*roles):
    def dep(c: HTTPBasicCredentials = Depends(basic), db: Session = Depends(get_db)):
        p = db.scalar(select(Petugas).where(Petugas.username == c.username, Petugas.aktif))
        if not p or not verify_password(c.password, p.password_hash):
            raise HTTPException(
                401,
                "Login salah",
                headers={"WWW-Authenticate": "Basic"},
            )

        # Migrasi otomatis hash lama setelah login berhasil.
        if not p.password_hash.startswith("pbkdf2_sha256$"):
            p.password_hash = hp(c.password)
            db.commit()
        if p.role not in roles: raise HTTPException(403, "Tidak punya akses")
        return p
    return dep
pos_user, admin_user = login("SATPAM", "ADMIN_IT"), login("ADMIN_IT")

basic_opt = HTTPBasic(auto_error=False)
def tap_auth(x_device_key: str | None = Header(None), c: HTTPBasicCredentials | None = Depends(basic_opt),
             db: Session = Depends(get_db)):
    if x_device_key and secrets.compare_digest(x_device_key, DEVICE_KEY): return "mesin"
    if c: return pos_user(c, db)
    raise HTTPException(401, "X-Device-Key salah", headers={"WWW-Authenticate": "Basic"})

clients: set[WebSocket] = set()

ws_tickets: dict[str, float] = {}
ws_tickets_lock = Lock()
async def push(ev):
    for w in list(clients):
        try: await w.send_json(ev)
        except Exception: clients.discard(w)

LABEL = {"check_in": "MASUK", "check_out": "KELUAR", "deny": "DITOLAK"}
def event(l: Log, action, reason=None):
    return {"action": action, "reason": reason, "led": {"check_in": "green", "check_out": "blue"}.get(action, "red"),
            "nama": l.nama, "peran": l.peran, "plat": fmt_plat(l.plat), "jenis": l.jenis, "uid": l.uid, "device": l.device,
            "waktu": datetime.now().strftime("%H:%M:%S"),
            "l1": LABEL[action], "l2": (l.nama or "")[:20], "l3": fmt_plat(l.plat)}  # baris LCD untuk mesin

def row(l: Log):
    jam = ((l.keluar or datetime.now()) - l.masuk).total_seconds() / 3600
    return {"id": l.id, "nama": l.nama, "peran": l.peran, "plat": fmt_plat(l.plat), "jenis": l.jenis, "uid": l.uid,
            "status": l.status, "masuk": l.masuk.strftime("%d/%m %H:%M"), "keluar": l.keluar.strftime("%d/%m %H:%M") if l.keluar else "",
            "durasi_menit": 0 if l.status == "DITOLAK" else int(jam * 60), "overstay": l.status == "DI_DALAM" and jam > OVERSTAY_JAM,
            "metode": l.metode, "keperluan": l.keperluan or "", "catatan": l.catatan or ""}

def toggle(db, u: Pengguna, device, metode, petugas=None):
    l = db.scalar(select(Log).where(Log.pengguna_id == u.id, Log.status == "DI_DALAM"))
    if l:
        l.status, l.keluar, l.petugas_keluar, action = "SELESAI", datetime.now(), petugas, "check_out"
    else:
        l = Log(pengguna_id=u.id, tipe="CIVITAS", nama=u.nama, peran=u.peran, uid=u.uid_rfid, plat=u.plat_nomor,
                jenis=u.jenis, metode=metode, status="DI_DALAM", masuk=datetime.now(), device=device)
        db.add(l); action = "check_in"
    db.commit()
    return l, action


# ---------- Skema input ----------
class _V(BaseModel):
    @field_validator("uid_rfid", check_fields=False)
    @classmethod
    def _u(cls, v): return cek_uid(v)
    @field_validator("plat_nomor", check_fields=False)
    @classmethod
    def _p(cls, v): return cek_plat(v) if v is not None else v

class TapIn(BaseModel):
    device_code: str = "POS-01"
    uid: str
    @field_validator("uid")
    @classmethod
    def _u(cls, v): return cek_uid(v) or (_ for _ in ()).throw(ValueError("uid kosong"))

class PlatIn(_V): plat_nomor: str
class TamuIn(_V):
    nama_tamu: str = Field(min_length=2, max_length=120)
    plat_nomor: str
    jenis: Literal["MOTOR", "MOBIL"] = "MOTOR"
    keperluan: str = Field(min_length=2, max_length=200)
class ForceIn(BaseModel):
    log_id: int
    catatan: str = Field(min_length=3, max_length=200)
class PenggunaIn(_V):
    nama: str = Field(min_length=2, max_length=120)
    peran: Literal["MAHASISWA", "DOSEN", "TENDIK"]
    nomor_induk: str | None = None
    plat_nomor: str
    jenis: Literal["MOTOR", "MOBIL"] = "MOTOR"
    uid_rfid: str | None = None
class PenggunaUbah(_V):  # kirim hanya field yang diubah; uid_rfid: null = lepas kartu
    nama: str | None = None
    nomor_induk: str | None = None
    plat_nomor: str | None = None
    jenis: Literal["MOTOR", "MOBIL"] | None = None
    uid_rfid: str | None = None
    aktif: bool | None = None
    status_verifikasi: Literal["MENUNGGU", "DISETUJUI", "DITOLAK"] | None = None
    catatan_admin: str | None = Field(None, max_length=200)


# ---------- Aplikasi ----------
@asynccontextmanager
async def lifespan(_):
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if not db.scalar(select(Petugas)):
            db.add_all([Petugas(username="admin", password_hash=hp(os.getenv("ADMIN_PW", "admin123")), nama="Admin IT", role="ADMIN_IT"),
                        Petugas(username="satpam", password_hash=hp(os.getenv("SATPAM_PW", "satpam123")), nama="Satpam Pos", role="SATPAM")])
            db.commit()
    yield

app = FastAPI(title="E-Logbook Parkir RFID", lifespan=lifespan)
page = lambda f: FileResponse(os.path.join(STATIC, f))

@app.get("/", include_in_schema=False)
def root(): return RedirectResponse("/pos")
@app.get("/pos", include_in_schema=False)
def pos(_=Depends(pos_user)): return page("pos.html")
@app.get("/admin", include_in_schema=False)
def admin(_=Depends(admin_user)): return page("admin.html")

@app.post("/api/v1/ws-ticket")
def buat_ws_ticket(_=Depends(pos_user)):
    now = clock.monotonic()
    ticket = secrets.token_urlsafe(32)

    with ws_tickets_lock:
        # Bersihkan tiket yang sudah kedaluwarsa.
        expired = [
            key for key, expiry in ws_tickets.items()
            if expiry <= now
        ]

        for key in expired:
            ws_tickets.pop(key, None)

        ws_tickets[ticket] = now + 30

    return {
        "ticket": ticket,
        "expires_in": 30
    }

@app.websocket("/ws")
async def ws(w: WebSocket):
    await w.accept()

    # Klien harus mengirim tiket dalam waktu 5 detik.
    try:
        ticket = await asyncio.wait_for(
            w.receive_text(),
            timeout=5
        )
    except asyncio.TimeoutError:
        await w.close(code=1008)
        return
    except WebSocketDisconnect:
        return

    # Ambil dan hapus tiket agar tidak bisa dipakai ulang.
    with ws_tickets_lock:
        expiry = ws_tickets.pop(ticket, None)

    if expiry is None or expiry <= clock.monotonic():
        await w.close(code=1008)
        return

    clients.add(w)

    try:
        # Konfirmasi bahwa tiket berhasil diverifikasi.
        await w.send_json({"type": "authenticated"})

        while True:
            await w.receive_text()
    except WebSocketDisconnect:
        clients.discard(w)

@app.post("/api/v1/tap")
async def tap(b: TapIn, db: Session = Depends(get_db), _=Depends(tap_auth)):
    u = db.scalar(select(Pengguna).where(Pengguna.uid_rfid == b.uid))
    if u and u.aktif and u.status_verifikasi == "DISETUJUI":
        l, action = toggle(db, u, b.device_code, "TAP"); reason = None
    else:
        action = "deny"
        reason = "unknown_card" if not u else ("blocked" if not u.aktif else "not_verified")
        l = Log(tipe="CIVITAS", nama=u.nama if u else "Kartu tidak dikenal", peran=u.peran if u else None, uid=b.uid,
                plat=u.plat_nomor if u else None, jenis=u.jenis if u else None, metode="TAP", status="DITOLAK",
                masuk=datetime.now(), catatan=reason, device=b.device_code)
        db.add(l); db.commit()
    ev = event(l, action, reason); await push(ev); return ev

@app.post("/api/v1/lupa-kartu")  # F4
async def lupa_kartu(b: PlatIn, db: Session = Depends(get_db), p=Depends(pos_user)):
    u = db.scalar(select(Pengguna).where(Pengguna.plat_nomor == b.plat_nomor, Pengguna.aktif,
                                    Pengguna.status_verifikasi == "DISETUJUI"))
    if not u: raise HTTPException(404, "Plat belum terdaftar atau akun nonaktif")
    l, action = toggle(db, u, "POS-MANUAL", "LUPA_KARTU", p.username)
    ev = event(l, action); await push(ev); return ev

@app.post("/api/v1/tamu")  # F2
async def tamu(b: TamuIn, db: Session = Depends(get_db), _=Depends(pos_user)):
    if db.scalar(select(Log).where(Log.plat == b.plat_nomor, Log.status == "DI_DALAM")):
        raise HTTPException(409, "Plat ini sudah tercatat di dalam")
    l = Log(tipe="TAMU", nama=b.nama_tamu, peran="TAMU", plat=b.plat_nomor, jenis=b.jenis, keperluan=b.keperluan,
            metode="TAMU", status="DI_DALAM", masuk=datetime.now(), device="POS-MANUAL")
    db.add(l); db.commit()
    ev = event(l, "check_in"); await push(ev); return ev

@app.post("/api/v1/force-checkout")
async def force_checkout(b: ForceIn, db: Session = Depends(get_db), p=Depends(pos_user)):
    l = db.get(Log, b.log_id)
    if not l or l.status != "DI_DALAM": raise HTTPException(404, "Sesi aktif tidak ditemukan")
    l.status, l.keluar, l.petugas_keluar, l.catatan, l.metode = "SELESAI", datetime.now(), p.username, b.catatan, "FORCE"
    db.commit()
    ev = event(l, "check_out"); await push(ev); return ev

@app.get("/api/v1/log")
def daftar(status: Literal["DI_DALAM", "SELESAI", "DITOLAK"] = "DI_DALAM", q: str = "",
           db: Session = Depends(get_db), _=Depends(pos_user)):
    st = select(Log).where(Log.status == status)
    if q.strip():
        plat_q = re.sub(r"\s+", "", q).upper()
        st = st.where(or_(func.upper(Log.nama).like(f"%{q.strip().upper()}%"), Log.plat.like(f"%{plat_q}%")))
    return [row(l) for l in db.scalars(st.order_by(Log.masuk.desc()).limit(300))]

@app.get("/api/v1/stats")
def stats(db: Session = Depends(get_db), _=Depends(pos_user)):
    di = [row(l) for l in db.scalars(select(Log).where(Log.status == "DI_DALAM"))]
    hari = datetime.combine(date.today(), time.min)
    return {"motor": sum(r["jenis"] == "MOTOR" for r in di), "mobil": sum(r["jenis"] == "MOBIL" for r in di),
            "overstay": sum(r["overstay"] for r in di),
            "ditolak": db.scalar(select(func.count()).select_from(Log).where(Log.status == "DITOLAK", Log.masuk >= hari))}

@app.get("/api/v1/log.csv")  # rekap hari ini (shift)
def unduh(db: Session = Depends(get_db), _=Depends(pos_user)):
    cols = ["id", "nama", "peran", "plat", "jenis", "uid", "status", "masuk", "keluar", "durasi_menit", "metode", "keperluan", "catatan"]
    out = io.StringIO(); w = csv.writer(out); w.writerow(cols)
    for l in db.scalars(select(Log).where(Log.masuk >= datetime.combine(date.today(), time.min)).order_by(Log.masuk)):
        r = row(l); w.writerow([r[c] for c in cols])
    return StreamingResponse(iter([out.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f"attachment; filename=logbook-{date.today()}.csv"})

# ----- Admin: civitas = KTM + plat dalam satu data -----
ser = lambda u: {"id": u.id, "nama": u.nama, "peran": u.peran, "nomor_induk": u.nomor_induk, "plat": fmt_plat(u.plat_nomor),
                 "jenis": u.jenis, "uid_rfid": u.uid_rfid, "aktif": u.aktif,
                 "status_verifikasi": u.status_verifikasi, "catatan_admin": u.catatan_admin}

def simpan(db, u, data):
    for k, v in data.items(): setattr(u, k, v)
    try: db.add(u); db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, "UID atau plat nomor sudah dipakai akun lain")
    return ser(u)

@app.get("/api/v1/admin/pengguna")
def list_pengguna(db: Session = Depends(get_db), _=Depends(admin_user)):
    return [ser(u) for u in db.scalars(select(Pengguna).order_by(Pengguna.nama))]

@app.post("/api/v1/admin/pengguna", status_code=201)
def buat(b: PenggunaIn, db: Session = Depends(get_db), _=Depends(admin_user)):
    return simpan(db, Pengguna(), b.model_dump())

@app.patch("/api/v1/admin/pengguna/{pid}")
def ubah(pid: int, b: PenggunaUbah, db: Session = Depends(get_db), _=Depends(admin_user)):
    u = db.get(Pengguna, pid)
    if not u: raise HTTPException(404, "Data tidak ditemukan")
    data = b.model_dump(exclude_unset=True)
    if data.get("uid_rfid") and u.status_verifikasi == "MENUNGGU" and "status_verifikasi" not in data:
        data["status_verifikasi"] = "DISETUJUI"  # KTM ditautkan = admin sudah melihat KTM langsung
    return simpan(db, u, data)


# ----- Portal civitas (publik, tanpa login) -----
@app.get("/portal", include_in_schema=False)
def portal(): return page("portal.html")

class DaftarIn(_V):
    nama: str = Field(min_length=2, max_length=120)
    peran: Literal["MAHASISWA", "DOSEN", "TENDIK"]
    nomor_induk: str = Field(min_length=3, max_length=30)
    plat_nomor: str
    jenis: Literal["MOTOR", "MOBIL"] = "MOTOR"

@app.post("/api/v1/portal/daftar", status_code=201)
def daftar_mandiri(b: DaftarIn, db: Session = Depends(get_db)):
    simpan(db, Pengguna(status_verifikasi="MENUNGGU"), b.model_dump())
    return {"status_verifikasi": "MENUNGGU"}

@app.get("/api/v1/portal/status")
def status_portal(nomor_induk: str, plat_nomor: str, db: Session = Depends(get_db)):
    try: plat = cek_plat(plat_nomor)
    except ValueError as e: raise HTTPException(422, str(e))
    u = db.scalar(select(Pengguna).where(Pengguna.nomor_induk == nomor_induk.strip(), Pengguna.plat_nomor == plat))
    if not u: raise HTTPException(404, "Data tidak ditemukan. Periksa NIM/NIP dan plat nomor.")
    return {"nama": u.nama, "plat": fmt_plat(u.plat_nomor), "status_verifikasi": u.status_verifikasi,
            "catatan_admin": u.catatan_admin, "kartu_terpasang": bool(u.uid_rfid)}
