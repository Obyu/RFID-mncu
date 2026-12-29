"""E-Logbook Parkir RFID (tanpa saldo/tarif, KTM + plat jadi satu data).
Jalankan: uvicorn main:app --host 0.0.0.0 --port 8000
"""
import base64, binascii, csv, hashlib, io, os, re, secrets
import asyncio
import time as clock
from threading import Lock
from contextlib import asynccontextmanager
from datetime import date, datetime, time, timedelta
from typing import Literal
from urllib.parse import quote
from dotenv import load_dotenv
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import ForeignKey, String, create_engine, delete, func, or_, select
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

class SesiLogin(Base):
    __tablename__ = "sesi_login"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    petugas_id: Mapped[int] = mapped_column(ForeignKey("petugas.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)

class AkunMember(Base):  # akun login untuk civitas (mahasiswa / dosen / tendik)
    __tablename__ = "akun_member"
    id: Mapped[int] = mapped_column(primary_key=True)
    pengguna_id: Mapped[int] = mapped_column(ForeignKey("pengguna.id", ondelete="CASCADE"), unique=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    password_hash: Mapped[str]
    aktif: Mapped[bool] = mapped_column(default=True)

class SesiMember(Base):
    __tablename__ = "sesi_member"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    member_id: Mapped[int] = mapped_column(ForeignKey("akun_member.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)

class NotifikasiVerifikasi(Base):  # verifikasi member jika masuk manual dengan plat berbeda
    __tablename__ = "notifikasi_verifikasi"
    id: Mapped[int] = mapped_column(primary_key=True)
    pengguna_id: Mapped[int] = mapped_column(ForeignKey("pengguna.id", ondelete="CASCADE"), index=True)
    log_id: Mapped[int | None] = mapped_column(ForeignKey("log_parkir.id", ondelete="SET NULL"))
    nim: Mapped[str] = mapped_column(String(30))
    nama_input: Mapped[str] = mapped_column(String(120))
    plat_input: Mapped[str] = mapped_column(String(15))
    plat_terdaftar: Mapped[str] = mapped_column(String(15))
    jenis: Mapped[str] = mapped_column(String(10))
    petugas_pos: Mapped[str | None] = mapped_column(String(50))
    status: Mapped[str] = mapped_column(String(15), default="MENUNGGU", index=True)  # MENUNGGU / DIKONFIRMASI / DITOLAK
    catatan_member: Mapped[str | None] = mapped_column(String(200))
    dibuat_pada: Mapped[datetime]
    dijawab_pada: Mapped[datetime | None]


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

SESSION_COOKIE = "elog_session"
MEMBER_COOKIE = "elog_member_session"
SESSION_TTL = timedelta(hours=12)

def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def _petugas_dari_sesi(token: str | None, db: Session) -> Petugas | None:
    if not token:
        return None
    sesi = db.get(SesiLogin, _hash_token(token))
    if not sesi:
        return None
    if sesi.expires_at <= datetime.now():
        db.delete(sesi)
        db.commit()
        return None
    p = db.get(Petugas, sesi.petugas_id)
    if not p or not p.aktif:
        db.delete(sesi)
        db.commit()
        return None
    return p

def _buat_sesi(db: Session, petugas_id: int) -> str:
    now = datetime.now()
    db.execute(delete(SesiLogin).where(SesiLogin.expires_at <= now))
    token = secrets.token_urlsafe(32)
    db.add(SesiLogin(token_hash=_hash_token(token), petugas_id=petugas_id, expires_at=now + SESSION_TTL))
    db.commit()
    return token

def _hapus_sesi(db: Session, token: str | None) -> None:
    if not token:
        return
    db.execute(delete(SesiLogin).where(SesiLogin.token_hash == _hash_token(token)))
    db.commit()

def _member_dari_sesi(token: str | None, db: Session) -> tuple[AkunMember, Pengguna] | None:
    if not token:
        return None
    sesi = db.get(SesiMember, _hash_token(token))
    if not sesi:
        return None
    if sesi.expires_at <= datetime.now():
        db.delete(sesi)
        db.commit()
        return None
    m = db.get(AkunMember, sesi.member_id)
    if not m or not m.aktif:
        db.delete(sesi)
        db.commit()
        return None
    u = db.get(Pengguna, m.pengguna_id)
    if not u:
        return None
    return m, u

def _buat_sesi_member(db: Session, member_id: int) -> str:
    now = datetime.now()
    db.execute(delete(SesiMember).where(SesiMember.expires_at <= now))
    token = secrets.token_urlsafe(32)
    db.add(SesiMember(token_hash=_hash_token(token), member_id=member_id, expires_at=now + SESSION_TTL))
    db.commit()
    return token

def _hapus_sesi_member(db: Session, token: str | None) -> None:
    if not token:
        return
    db.execute(delete(SesiMember).where(SesiMember.token_hash == _hash_token(token)))
    db.commit()

def _verifikasi_member(identifier: str, password: str, db: Session) -> tuple[AkunMember, Pengguna] | None:
    ident = identifier.strip().upper()
    if not ident:
        return None
    m = db.scalar(select(AkunMember).where(func.upper(AkunMember.username) == ident, AkunMember.aktif))
    if not m:
        u = db.scalar(select(Pengguna).where(func.upper(Pengguna.nomor_induk) == ident))
        if u:
            m = db.scalar(select(AkunMember).where(AkunMember.pengguna_id == u.id, AkunMember.aktif))
    if not m or not verify_password(password, m.password_hash):
        return None
    u = db.get(Pengguna, m.pengguna_id)
    if not u:
        return None
    return m, u

def member_user(
    member_token: str | None = Cookie(None, alias=MEMBER_COOKIE),
    db: Session = Depends(get_db),
) -> tuple[AkunMember, Pengguna]:
    pair = _member_dari_sesi(member_token, db)
    if not pair:
        raise HTTPException(401, "Silakan login sebagai member terlebih dahulu")
    return pair

def _next_aman(target: str | None, role: str) -> str:
    if role == "MEMBER":
        return "/member"
    default = "/admin" if role == "ADMIN_IT" else "/pos"
    if target in ("/pos", "/admin"):
        if target == "/admin" and role != "ADMIN_IT":
            return "/pos"
        return target
    return default

def _verifikasi_petugas(username: str, password: str, db: Session) -> Petugas | None:
    p = db.scalar(select(Petugas).where(Petugas.username == username, Petugas.aktif))
    if not p or not verify_password(password, p.password_hash):
        return None
    # Migrasi otomatis hash lama setelah login berhasil.
    if not p.password_hash.startswith("pbkdf2_sha256$"):
        p.password_hash = hp(password)
        db.commit()
    return p

def _ambil_petugas_opsional(
    db: Session,
    c: HTTPBasicCredentials | None,
    session_token: str | None,
) -> Petugas | None:
    p = _petugas_dari_sesi(session_token, db)
    if p:
        return p
    if c:
        return _verifikasi_petugas(c.username, c.password, db)
    return None

basic = HTTPBasic(auto_error=False)
def login(*roles):
    def dep(
        c: HTTPBasicCredentials | None = Depends(basic),
        session_token: str | None = Cookie(None, alias=SESSION_COOKIE),
        db: Session = Depends(get_db),
    ):
        p = _ambil_petugas_opsional(db, c, session_token)
        if not p:
            raise HTTPException(
                401,
                "Login salah",
                headers={"WWW-Authenticate": "Basic"},
            )
        if p.role not in roles: raise HTTPException(403, "Tidak punya akses")
        return p
    return dep
pos_user, admin_user = login("SATPAM", "ADMIN_IT"), login("ADMIN_IT")

basic_opt = HTTPBasic(auto_error=False)
def tap_auth(
    x_device_key: str | None = Header(None),
    c: HTTPBasicCredentials | None = Depends(basic_opt),
    session_token: str | None = Cookie(None, alias=SESSION_COOKIE),
    db: Session = Depends(get_db),
):
    if x_device_key and secrets.compare_digest(x_device_key, DEVICE_KEY): return "mesin"
    p = _petugas_dari_sesi(session_token, db)
    if p and p.role in ("SATPAM", "ADMIN_IT"): return p
    if c: return pos_user(c, session_token, db)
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
class ManualNimIn(_V):
    nomor_induk: str = Field(min_length=3, max_length=30)
    nama: str = Field(min_length=2, max_length=120)
    plat_nomor: str
    jenis: Literal["MOTOR", "MOBIL"] | None = None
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
    password: str | None = Field(None, max_length=200)
class MemberAkunIn(BaseModel):
    password: str = Field(min_length=6, max_length=200)
    username: str | None = Field(None, max_length=50)
class VerifikasiJawabIn(BaseModel):
    aksi: Literal["KONFIRMASI", "TOLAK"]
    catatan: str | None = Field(None, max_length=200)
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=200)
    next: str | None = None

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

@app.get("/login", include_in_schema=False)
def login_page(
    next: str | None = None,
    session_token: str | None = Cookie(None, alias=SESSION_COOKIE),
    member_token: str | None = Cookie(None, alias=MEMBER_COOKIE),
    db: Session = Depends(get_db),
):
    p = _petugas_dari_sesi(session_token, db)
    if p:
        return RedirectResponse(_next_aman(next, p.role), status_code=303)
    m = _member_dari_sesi(member_token, db)
    if m:
        return RedirectResponse("/member", status_code=303)
    return page("login.html")

@app.get("/assets/mncu-logo.png", include_in_schema=False)
def mncu_logo_asset():
    return FileResponse(os.path.join(STATIC, "mncu-logo-nav.png"), media_type="image/png")

@app.get("/assets/mncu-logo-white.png", include_in_schema=False)
def mncu_logo_white_asset():
    return FileResponse(os.path.join(STATIC, "mncu-logo-white.png"), media_type="image/png")

@app.post("/api/v1/login")
def api_login(b: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    ident = b.username.strip()
    p = _verifikasi_petugas(ident, b.password, db)
    if p:
        token = _buat_sesi(db, p.id)
        response.delete_cookie(MEMBER_COOKIE, path="/")
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            max_age=int(SESSION_TTL.total_seconds()),
            httponly=True,
            samesite="lax",
            secure=is_https,
            path="/",
        )
        return {
            "username": p.username,
            "nama": p.nama,
            "role": p.role,
            "redirect": _next_aman(b.next, p.role),
        }
    mp = _verifikasi_member(ident, b.password, db)
    if mp:
        m, u = mp
        token = _buat_sesi_member(db, m.id)
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.set_cookie(
            key=MEMBER_COOKIE,
            value=token,
            max_age=int(SESSION_TTL.total_seconds()),
            httponly=True,
            samesite="lax",
            secure=is_https,
            path="/",
        )
        return {
            "username": m.username,
            "nama": u.nama,
            "role": "MEMBER",
            "redirect": "/member",
        }
    raise HTTPException(401, "Username/NIM atau password salah.")

@app.post("/api/v1/logout")
def api_logout(
    response: Response,
    session_token: str | None = Cookie(None, alias=SESSION_COOKIE),
    member_token: str | None = Cookie(None, alias=MEMBER_COOKIE),
    db: Session = Depends(get_db),
):
    _hapus_sesi(db, session_token)
    _hapus_sesi_member(db, member_token)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(MEMBER_COOKIE, path="/")
    return {"ok": True}

@app.get("/api/v1/auth/me")
def api_me(p: Petugas = Depends(pos_user)):
    return {"username": p.username, "nama": p.nama, "role": p.role}

def _halaman_terproteksi(filename: str, roles: tuple[str, ...], next_path: str,
                         c: HTTPBasicCredentials | None, session_token: str | None, db: Session):
    p = _ambil_petugas_opsional(db, c, session_token)
    if not p:
        return RedirectResponse(f"/login?next={quote(next_path, safe='/')}", status_code=303)
    if p.role not in roles:
        return HTMLResponse(
            "<!doctype html><html lang='id'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Akses ditolak · E-Logbook</title>"
            "<style>body{margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.5 system-ui,sans-serif;"
            "background:linear-gradient(135deg,#254EDB,#102572);color:#050814;padding:16px}"
            ".card{background:#fff;border-radius:22px;padding:28px;max-width:420px;box-shadow:0 18px 42px rgba(5,8,20,.22)}"
            "a{display:inline-block;margin-top:14px;background:#1D42C2;color:#fff;text-decoration:none;padding:10px 16px;border-radius:10px;font-weight:600}</style>"
            "</head><body><div class='card'><h1 style='margin:0 0 8px;font-size:20px'>Akses ditolak</h1>"
            "<p style='margin:0;color:#475569'>Akun Anda tidak memiliki izin untuk membuka halaman ini.</p>"
            "<a href='/pos'>Kembali ke Pos Satpam</a></div></body></html>",
            status_code=403,
        )
    return page(filename)

@app.get("/pos", include_in_schema=False)
def pos(
    c: HTTPBasicCredentials | None = Depends(basic),
    session_token: str | None = Cookie(None, alias=SESSION_COOKIE),
    db: Session = Depends(get_db),
):
    return _halaman_terproteksi("pos.html", ("SATPAM", "ADMIN_IT"), "/pos", c, session_token, db)

@app.get("/admin", include_in_schema=False)
def admin(
    c: HTTPBasicCredentials | None = Depends(basic),
    session_token: str | None = Cookie(None, alias=SESSION_COOKIE),
    db: Session = Depends(get_db),
):
    return _halaman_terproteksi("admin.html", ("ADMIN_IT",), "/admin", c, session_token, db)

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

def _cari_pengguna_nim(db: Session, nim: str) -> Pengguna | None:
    nim_q = nim.strip().upper()
    if not nim_q:
        return None
    return db.scalar(
        select(Pengguna)
        .where(func.upper(Pengguna.nomor_induk) == nim_q)
        .order_by(
            (Pengguna.status_verifikasi == "DISETUJUI").desc(),
            Pengguna.aktif.desc(),
            Pengguna.id.desc(),
        )
    )

@app.get("/api/v1/pos/cek-nim")
def cek_nim(nim: str, db: Session = Depends(get_db), _=Depends(pos_user)):
    nim_q = nim.strip().upper()
    if len(nim_q) < 3:
        raise HTTPException(422, "NIM minimal 3 karakter")
    u = _cari_pengguna_nim(db, nim_q)
    if not u:
        return {"ada": False, "nomor_induk": nim_q}
    aktif_log = db.scalar(select(Log).where(Log.pengguna_id == u.id, Log.status == "DI_DALAM"))
    return {
        "ada": True,
        "id": u.id,
        "nomor_induk": u.nomor_induk,
        "nama": u.nama,
        "peran": u.peran,
        "plat": fmt_plat(u.plat_nomor),
        "jenis": u.jenis,
        "aktif": u.aktif,
        "status_verifikasi": u.status_verifikasi,
        "sedang_di_dalam": bool(aktif_log),
        "bisa_diproses": bool(u.aktif and u.status_verifikasi == "DISETUJUI"),
    }

@app.post("/api/v1/pos/manual-nim")
async def manual_nim(b: ManualNimIn, db: Session = Depends(get_db), p=Depends(pos_user)):
    nim_q = b.nomor_induk.strip().upper()
    u = _cari_pengguna_nim(db, nim_q)
    if not u:
        raise HTTPException(404, "Data mahasiswa dengan NIM tersebut tidak ditemukan")
    if not u.aktif:
        raise HTTPException(403, "Akun mahasiswa sedang nonaktif")
    if u.status_verifikasi != "DISETUJUI":
        raise HTTPException(403, "Data mahasiswa belum disetujui admin")
    perlu_verifikasi = False
    notif_id = None
    l = db.scalar(select(Log).where(Log.pengguna_id == u.id, Log.status == "DI_DALAM"))
    if l:
        l.status, l.keluar, l.petugas_keluar = "SELESAI", datetime.now(), p.username
        suffix = f"Keluar manual NIM {nim_q}"
        l.catatan = (f"{l.catatan} | {suffix}" if l.catatan else suffix)[:200]
        action = "check_out"
    else:
        if db.scalar(select(Log).where(Log.plat == b.plat_nomor, Log.status == "DI_DALAM")):
            raise HTTPException(409, "Plat ini sudah tercatat di dalam")
        plat_berbeda = b.plat_nomor != u.plat_nomor
        catatan_log = (
            f"Plat belum terdaftar ({fmt_plat(b.plat_nomor)}), menunggu verifikasi member"
            if plat_berbeda
            else f"Kartu tidak terbaca (NIM {nim_q})"
        )[:200]
        l = Log(
            pengguna_id=u.id,
            tipe="CIVITAS",
            nama=b.nama.strip(),
            peran=u.peran,
            uid=u.uid_rfid,
            plat=b.plat_nomor,
            jenis=b.jenis or u.jenis,
            metode="LUPA_KARTU",
            status="DI_DALAM",
            masuk=datetime.now(),
            device="POS-MANUAL",
            catatan=catatan_log,
        )
        db.add(l)
        db.flush()
        if plat_berbeda:
            n = NotifikasiVerifikasi(
                pengguna_id=u.id,
                log_id=l.id,
                nim=u.nomor_induk or nim_q,
                nama_input=b.nama.strip(),
                plat_input=b.plat_nomor,
                plat_terdaftar=u.plat_nomor,
                jenis=b.jenis or u.jenis,
                petugas_pos=p.username,
                status="MENUNGGU",
                dibuat_pada=datetime.now(),
            )
            db.add(n)
            db.flush()
            perlu_verifikasi = True
            notif_id = n.id
        action = "check_in"
    db.commit()
    ev = event(l, action)
    ev["perlu_verifikasi_member"] = perlu_verifikasi
    ev["notifikasi_id"] = notif_id
    await push(ev)
    return ev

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
def _ser_user(u: Pengguna, member_map: dict[int, AkunMember] | None = None):
    m = member_map.get(u.id) if member_map is not None else None
    return {
        "id": u.id, "nama": u.nama, "peran": u.peran, "nomor_induk": u.nomor_induk,
        "plat": fmt_plat(u.plat_nomor), "jenis": u.jenis, "uid_rfid": u.uid_rfid,
        "aktif": u.aktif, "status_verifikasi": u.status_verifikasi, "catatan_admin": u.catatan_admin,
        "punya_akun_member": bool(m), "member_username": m.username if m else None,
    }

def _pasang_akun_member(db: Session, u: Pengguna, password: str, username: str | None = None) -> AkunMember:
    pw = password.strip()
    if len(pw) < 6:
        raise HTTPException(422, "Password member minimal 6 karakter")
    uname = (username or u.nomor_induk or "").strip()
    if not uname:
        raise HTTPException(422, "Username atau NIM/NIP wajib diisi untuk membuat akun member")
    existing_for_user = db.scalar(select(AkunMember).where(AkunMember.pengguna_id == u.id))
    if existing_for_user:
        if uname.upper() != existing_for_user.username.upper():
            clash = db.scalar(select(AkunMember).where(func.upper(AkunMember.username) == uname.upper(), AkunMember.id != existing_for_user.id))
            if clash:
                raise HTTPException(409, "Username member sudah dipakai akun lain")
            existing_for_user.username = uname
        existing_for_user.password_hash = hp(pw)
        existing_for_user.aktif = True
        db.commit()
        return existing_for_user
    clash = db.scalar(select(AkunMember).where(func.upper(AkunMember.username) == uname.upper()))
    if clash:
        raise HTTPException(409, "Username member sudah dipakai akun lain")
    m = AkunMember(pengguna_id=u.id, username=uname, password_hash=hp(pw), aktif=True)
    db.add(m)
    db.commit()
    return m

def simpan(db, u, data):
    for k, v in data.items(): setattr(u, k, v)
    try: db.add(u); db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, "UID atau plat nomor sudah dipakai akun lain")
    m = db.scalar(select(AkunMember).where(AkunMember.pengguna_id == u.id))
    return _ser_user(u, {u.id: m} if m else {})

@app.get("/api/v1/admin/pengguna")
def list_pengguna(db: Session = Depends(get_db), _=Depends(admin_user)):
    member_map = {m.pengguna_id: m for m in db.scalars(select(AkunMember))}
    return [_ser_user(u, member_map) for u in db.scalars(select(Pengguna).order_by(Pengguna.nama))]

@app.post("/api/v1/admin/pengguna", status_code=201)
def buat(b: PenggunaIn, db: Session = Depends(get_db), _=Depends(admin_user)):
    data = b.model_dump()
    pw = data.pop("password", None)
    if pw and pw.strip() and len(pw.strip()) < 6:
        raise HTTPException(422, "Password member minimal 6 karakter")
    u = Pengguna()
    res = simpan(db, u, data)
    if pw and pw.strip():
        m = _pasang_akun_member(db, u, pw)
        res["punya_akun_member"] = True
        res["member_username"] = m.username
    return res

@app.post("/api/v1/admin/pengguna/{pid}/akun-member")
def atur_akun_member(pid: int, b: MemberAkunIn, db: Session = Depends(get_db), _=Depends(admin_user)):
    u = db.get(Pengguna, pid)
    if not u:
        raise HTTPException(404, "Data tidak ditemukan")
    m = _pasang_akun_member(db, u, b.password, b.username)
    return {"ok": True, "username": m.username, "punya_akun_member": True}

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
    password: str | None = Field(None, max_length=200)

@app.post("/api/v1/portal/daftar", status_code=201)
def daftar_mandiri(b: DaftarIn, db: Session = Depends(get_db)):
    data = b.model_dump()
    pw = data.pop("password", None)
    if pw and pw.strip() and len(pw.strip()) < 6:
        raise HTTPException(422, "Password akun member minimal 6 karakter")
    u = Pengguna(status_verifikasi="MENUNGGU")
    simpan(db, u, data)
    akun_dibuat = False
    if pw and pw.strip():
        _pasang_akun_member(db, u, pw, u.nomor_induk)
        akun_dibuat = True
    return {"status_verifikasi": "MENUNGGU", "akun_member_dibuat": akun_dibuat}

@app.get("/api/v1/portal/status")
def status_portal(nomor_induk: str, plat_nomor: str, db: Session = Depends(get_db)):
    try: plat = cek_plat(plat_nomor)
    except ValueError as e: raise HTTPException(422, str(e))
    u = db.scalar(select(Pengguna).where(Pengguna.nomor_induk == nomor_induk.strip(), Pengguna.plat_nomor == plat))
    if not u: raise HTTPException(404, "Data tidak ditemukan. Periksa NIM/NIP dan plat nomor.")
    return {"nama": u.nama, "plat": fmt_plat(u.plat_nomor), "status_verifikasi": u.status_verifikasi,
            "catatan_admin": u.catatan_admin, "kartu_terpasang": bool(u.uid_rfid)}


# ----- Dashboard Member (civitas yang sudah login) -----
def _ser_notif(n: NotifikasiVerifikasi):
    return {
        "id": n.id,
        "log_id": n.log_id,
        "nim": n.nim,
        "nama_input": n.nama_input,
        "plat_input": fmt_plat(n.plat_input),
        "plat_terdaftar": fmt_plat(n.plat_terdaftar),
        "jenis": n.jenis,
        "petugas_pos": n.petugas_pos or "",
        "status": n.status,
        "catatan_member": n.catatan_member or "",
        "dibuat_pada": n.dibuat_pada.strftime("%d/%m/%Y %H:%M"),
        "dijawab_pada": n.dijawab_pada.strftime("%d/%m/%Y %H:%M") if n.dijawab_pada else "",
    }

@app.get("/member", include_in_schema=False)
def member_page(
    member_token: str | None = Cookie(None, alias=MEMBER_COOKIE),
    db: Session = Depends(get_db),
):
    if not _member_dari_sesi(member_token, db):
        return RedirectResponse("/login?next=/member", status_code=303)
    return page("member.html")

@app.get("/api/v1/member/dashboard")
def member_dashboard(
    pair: tuple[AkunMember, Pengguna] = Depends(member_user),
    db: Session = Depends(get_db),
):
    m, u = pair
    logs = list(
        db.scalars(
            select(Log)
            .where(Log.pengguna_id == u.id)
            .order_by(Log.masuk.desc())
            .limit(200)
        )
    )
    now = datetime.now()
    total_menit = 0
    total_kunjungan = 0
    sedang_di_dalam = False
    sesi_aktif_menit = 0
    riwayat = []
    for l in logs:
        if l.status != "DITOLAK":
            dur = max(0, int(((l.keluar or now) - l.masuk).total_seconds() // 60))
            total_menit += dur
            total_kunjungan += 1
            if l.status == "DI_DALAM":
                sedang_di_dalam = True
                sesi_aktif_menit = dur
        else:
            dur = 0
        riwayat.append({
            "id": l.id,
            "nama": l.nama,
            "plat": fmt_plat(l.plat),
            "jenis": l.jenis,
            "metode": l.metode,
            "status": l.status,
            "masuk": l.masuk.strftime("%d/%m/%Y %H:%M"),
            "keluar": l.keluar.strftime("%d/%m/%Y %H:%M") if l.keluar else "",
            "durasi_menit": dur,
            "overstay": l.status == "DI_DALAM" and (dur / 60) > OVERSTAY_JAM,
            "catatan": l.catatan or "",
        })
    notifs = list(
        db.scalars(
            select(NotifikasiVerifikasi)
            .where(NotifikasiVerifikasi.pengguna_id == u.id)
            .order_by(NotifikasiVerifikasi.dibuat_pada.desc())
            .limit(50)
        )
    )
    pending = [_ser_notif(n) for n in notifs if n.status == "MENUNGGU"]
    hist_notif = [_ser_notif(n) for n in notifs if n.status != "MENUNGGU"]
    return {
        "profil": {
            "username": m.username,
            "nama": u.nama,
            "peran": u.peran,
            "nomor_induk": u.nomor_induk or "",
            "plat": fmt_plat(u.plat_nomor),
            "jenis": u.jenis,
            "uid_rfid": u.uid_rfid or "",
            "kartu_terpasang": bool(u.uid_rfid),
            "aktif": u.aktif,
            "status_verifikasi": u.status_verifikasi,
            "catatan_admin": u.catatan_admin or "",
        },
        "statistik": {
            "total_menit": total_menit,
            "total_jam": round(total_menit / 60, 1),
            "total_kunjungan": total_kunjungan,
            "sedang_di_dalam": sedang_di_dalam,
            "sesi_aktif_menit": sesi_aktif_menit,
            "jumlah_verifikasi_menunggu": len(pending),
        },
        "verifikasi_menunggu": pending,
        "riwayat_verifikasi": hist_notif,
        "riwayat_parkir": riwayat,
    }

@app.post("/api/v1/member/verifikasi/{nid}")
async def member_jawab_verifikasi(
    nid: int,
    b: VerifikasiJawabIn,
    pair: tuple[AkunMember, Pengguna] = Depends(member_user),
    db: Session = Depends(get_db),
):
    _, u = pair
    n = db.get(NotifikasiVerifikasi, nid)
    if not n or n.pengguna_id != u.id:
        raise HTTPException(404, "Notifikasi verifikasi tidak ditemukan")
    if n.status != "MENUNGGU":
        raise HTTPException(409, "Notifikasi ini sudah dijawab")
    now = datetime.now()
    n.status = "DIKONFIRMASI" if b.aksi == "KONFIRMASI" else "DITOLAK"
    n.catatan_member = (b.catatan or "").strip()[:200] or None
    n.dijawab_pada = now
    if n.log_id:
        l = db.get(Log, n.log_id)
        if l:
            if b.aksi == "KONFIRMASI":
                l.catatan = f"Terverifikasi member: benar ({fmt_plat(n.plat_input)})"[:200]
            else:
                extra = f" - {n.catatan_member}" if n.catatan_member else ""
                l.catatan = f"ALERT MEMBER: BUKAN SAYA ({fmt_plat(n.plat_input)}){extra}"[:200]
    db.commit()
    await push({
        "type": "member_verifikasi",
        "status": n.status,
        "nama": u.nama,
        "nim": n.nim,
        "plat": fmt_plat(n.plat_input),
        "catatan": n.catatan_member or "",
        "waktu": now.strftime("%H:%M:%S"),
    })
    return _ser_notif(n)
