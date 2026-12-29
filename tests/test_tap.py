
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from starlette.websockets import WebSocketDisconnect
from app import main

@pytest.fixture
def client(testing_session_local):
    def override_get_db():
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[main.get_db] = override_get_db

    # Pastikan setiap pengujian dimulai dari state bersih.
    with main.ws_tickets_lock:
        main.ws_tickets.clear()

    main.clients.clear()

    test_client = TestClient(main.app)

    try:
        yield test_client
    finally:
        main.app.dependency_overrides.pop(main.get_db, None)

        with main.ws_tickets_lock:
            main.ws_tickets.clear()

        main.clients.clear()

@pytest.fixture
def testing_session_local(tmp_path):
    # Database sementara khusus pengujian.
    db_path = tmp_path / "test.db"

    test_engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )

    TestingSessionLocal = sessionmaker(
        bind=test_engine,
        expire_on_commit=False,
    )

    main.Base.metadata.create_all(bind=test_engine)

    yield TestingSessionLocal

    test_engine.dispose()


@pytest.fixture
def client(testing_session_local):
    # Mengarahkan koneksi endpoint ke database pengujian.
    def override_get_db():
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[main.get_db] = override_get_db

    # Tidak memakai context manager agar lifespan
    # tidak menjalankan inisialisasi database utama.
    test_client = TestClient(main.app)

    yield test_client

    main.app.dependency_overrides.pop(main.get_db, None)


def buat_pengguna(
    testing_session_local,
    uid="A1B2C3D4",
    aktif=True,
    status="DISETUJUI",
):
    with testing_session_local() as db:
        pengguna = main.Pengguna(
            uid_rfid=uid,
            peran="MAHASISWA",
            nama="Pengguna Pengujian",
            nomor_induk="TEST001",
            plat_nomor="B1234XYZ",
            jenis="MOTOR",
            aktif=aktif,
            status_verifikasi=status,
        )

        db.add(pengguna)
        db.commit()


def kirim_tap(client, uid):
    return client.post(
        "/api/v1/tap",
        headers={"X-Device-Key": main.DEVICE_KEY},
        json={
            "device_code": "TEST-POS",
            "uid": uid,
        },
    )


def test_tap_masuk(client, testing_session_local):
    buat_pengguna(testing_session_local)

    response = kirim_tap(client, "A1B2C3D4")

    assert response.status_code == 200

    data = response.json()

    assert data["action"] == "check_in"
    assert data["reason"] is None
    assert data["led"] == "green"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))

        assert log.status == "DI_DALAM"
        assert log.metode == "TAP"


def test_tap_keluar(client, testing_session_local):
    buat_pengguna(testing_session_local)

    # Tap pertama untuk masuk.
    kirim_tap(client, "A1B2C3D4")

    # Tap kedua untuk keluar.
    response = kirim_tap(client, "A1B2C3D4")

    assert response.status_code == 200

    data = response.json()

    assert data["action"] == "check_out"
    assert data["reason"] is None
    assert data["led"] == "blue"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))

        assert log.status == "SELESAI"
        assert log.keluar is not None


def test_kartu_tidak_dikenal(client, testing_session_local):
    response = kirim_tap(client, "FFFFFFFF")

    assert response.status_code == 200

    data = response.json()

    assert data["action"] == "deny"
    assert data["reason"] == "unknown_card"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))

        assert log.status == "DITOLAK"


def test_akun_nonaktif(client, testing_session_local):
    buat_pengguna(
        testing_session_local,
        aktif=False,
    )

    response = kirim_tap(client, "A1B2C3D4")

    assert response.status_code == 200
    assert response.json()["action"] == "deny"
    assert response.json()["reason"] == "blocked"


def test_akun_belum_verifikasi(client, testing_session_local):
    buat_pengguna(
        testing_session_local,
        status="MENUNGGU",
    )

    response = kirim_tap(client, "A1B2C3D4")

    assert response.status_code == 200
    assert response.json()["action"] == "deny"
    assert response.json()["reason"] == "not_verified"
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-Device-Key": "KUNCI-SALAH"},
    ],
)
def test_tap_tanpa_kunci_mesin_ditolak(client, headers):
    response = client.post(
        "/api/v1/tap",
        headers=headers,
        json={
            "device_code": "TEST-POS",
            "uid": "A1B2C3D4",
        },
    )

    assert response.status_code == 401


def buat_petugas(testing_session_local, username, role):
    with testing_session_local() as db:
        petugas = main.Petugas(
            username=username,
            password_hash=main.hp("test123"),
            nama=username,
            role=role,
            aktif=True,
        )
        db.add(petugas)
        db.commit()


def test_admin_bisa_melihat_pengguna(client, testing_session_local):
    buat_petugas(testing_session_local, "admin", "ADMIN_IT")
    buat_pengguna(testing_session_local)

    response = client.get(
        "/api/v1/admin/pengguna",
        auth=("admin", "test123"),
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["nama"] == "Pengguna Pengujian"


def test_satpam_ditolak_dari_endpoint_admin(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.get(
        "/api/v1/admin/pengguna",
        auth=("satpam", "test123"),
    )

    assert response.status_code == 403


def test_portal_bisa_mendaftarkan_pengguna(client):
    response = client.post(
        "/api/v1/portal/daftar",
        json={
            "nama": "Mahasiswa Portal",
            "peran": "MAHASISWA",
            "nomor_induk": "TEST2026",
            "plat_nomor": "B 1234 XYZ",
            "jenis": "MOTOR",
        },
    )

    assert response.status_code == 201
    assert response.json()["status_verifikasi"] == "MENUNGGU"

    status = client.get(
        "/api/v1/portal/status",
        params={
            "nomor_induk": "TEST2026",
            "plat_nomor": "B 1234 XYZ",
        },
    )

    assert status.status_code == 200
    assert status.json()["nama"] == "Mahasiswa Portal"
    assert status.json()["status_verifikasi"] == "MENUNGGU"


def test_portal_menolak_plat_nomor_duplikat(client):
    payload = {
        "nama": "Mahasiswa Pertama",
        "peran": "MAHASISWA",
        "nomor_induk": "TEST001",
        "plat_nomor": "B 1234 XYZ",
        "jenis": "MOTOR",
    }

    pertama = client.post("/api/v1/portal/daftar", json=payload)
    kedua = client.post(
        "/api/v1/portal/daftar",
        json={
            **payload,
            "nama": "Mahasiswa Kedua",
            "nomor_induk": "TEST002",
        },
    )

    assert pertama.status_code == 201
    assert kedua.status_code == 409


def test_admin_tautkan_uid_otomatis_menyetujui(client, testing_session_local):
    buat_petugas(testing_session_local, "admin", "ADMIN_IT")

    # Daftarkan pengguna melalui Portal.
    client.post(
        "/api/v1/portal/daftar",
        json={
            "nama": "Mahasiswa Pengujian",
            "peran": "MAHASISWA",
            "nomor_induk": "TEST003",
            "plat_nomor": "B 5678 XYZ",
            "jenis": "MOTOR",
        },
    )

    # Ambil ID pengguna dari database testing.
    with testing_session_local() as db:
        pengguna = db.scalar(
            select(main.Pengguna).where(
                main.Pengguna.nomor_induk == "TEST003"
            )
        )
        pengguna_id = pengguna.id

    # Admin menautkan UID RFID.
    response = client.patch(
        f"/api/v1/admin/pengguna/{pengguna_id}",
        auth=("admin", "test123"),
        json={"uid_rfid": "A1B2C3D4"},
    )

    assert response.status_code == 200
    assert response.json()["uid_rfid"] == "A1B2C3D4"
    assert response.json()["status_verifikasi"] == "DISETUJUI"
def test_admin_menolak_uid_duplikat(client, testing_session_local):
    buat_petugas(testing_session_local, "admin", "ADMIN_IT")

    # UID ini sudah dimiliki pengguna pertama.
    buat_pengguna(testing_session_local)

    response = client.post(
        "/api/v1/admin/pengguna",
        auth=("admin", "test123"),
        json={
            "nama": "Pengguna Kedua",
            "peran": "MAHASISWA",
            "nomor_induk": "TEST002",
            "plat_nomor": "B4321XYZ",
            "jenis": "MOTOR",
            "uid_rfid": "A1B2C3D4",
        },
    )

    assert response.status_code == 409


def test_lupa_kartu_berhasil_mencatat_masuk(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    response = client.post(
        "/api/v1/lupa-kartu",
        auth=("satpam", "test123"),
        json={"plat_nomor": "B 1234 XYZ"},
    )

    assert response.status_code == 200
    assert response.json()["action"] == "check_in"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))

        assert log.status == "DI_DALAM"
        assert log.metode == "LUPA_KARTU"
        assert log.device == "POS-MANUAL"


def test_tamu_berhasil_mencatat_masuk(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.post(
        "/api/v1/tamu",
        auth=("satpam", "test123"),
        json={
            "nama_tamu": "Tamu Pengujian",
            "plat_nomor": "B 5678 XYZ",
            "jenis": "MOBIL",
            "keperluan": "Kunjungan kampus",
        },
    )

    assert response.status_code == 200
    assert response.json()["action"] == "check_in"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))

        assert log.tipe == "TAMU"
        assert log.status == "DI_DALAM"
        assert log.metode == "TAMU"
        assert log.keperluan == "Kunjungan kampus"


def test_tamu_menolak_plat_yang_sudah_di_dalam(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    payload = {
        "nama_tamu": "Tamu Pertama",
        "plat_nomor": "B 5678 XYZ",
        "jenis": "MOTOR",
        "keperluan": "Kunjungan",
    }

    pertama = client.post(
        "/api/v1/tamu",
        auth=("satpam", "test123"),
        json=payload,
    )

    kedua = client.post(
        "/api/v1/tamu",
        auth=("satpam", "test123"),
        json=payload,
    )

    assert pertama.status_code == 200
    assert kedua.status_code == 409


def test_force_checkout_berhasil(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    # Buat sesi parkir aktif melalui tap RFID.
    masuk = kirim_tap(client, "A1B2C3D4")
    assert masuk.status_code == 200
    assert masuk.json()["action"] == "check_in"

    with testing_session_local() as db:
        log = db.scalar(
            select(main.Log).where(main.Log.status == "DI_DALAM")
        )
        log_id = log.id

    response = client.post(
        "/api/v1/force-checkout",
        auth=("satpam", "test123"),
        json={
            "log_id": log_id,
            "catatan": "Kendaraan keluar manual",
        },
    )

    assert response.status_code == 200
    assert response.json()["action"] == "check_out"

    with testing_session_local() as db:
        log = db.get(main.Log, log_id)

        assert log.status == "SELESAI"
        assert log.metode == "FORCE"
        assert log.keluar is not None
        assert log.petugas_keluar == "satpam"
        assert log.catatan == "Kendaraan keluar manual"


def test_riwayat_dan_statistik_parkir(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    # Buat satu kendaraan masuk.
    masuk = kirim_tap(client, "A1B2C3D4")
    assert masuk.status_code == 200

    # Periksa riwayat kendaraan di dalam.
    riwayat = client.get(
        "/api/v1/log",
        auth=("satpam", "test123"),
        params={
            "status": "DI_DALAM",
            "q": "Pengguna Pengujian",
        },
    )

    assert riwayat.status_code == 200
    assert len(riwayat.json()) == 1
    assert riwayat.json()[0]["metode"] == "TAP"

    # Periksa statistik parkir.
    statistik = client.get(
        "/api/v1/stats",
        auth=("satpam", "test123"),
    )

    assert statistik.status_code == 200
    assert statistik.json()["motor"] == 1
    assert statistik.json()["mobil"] == 0
    assert statistik.json()["overstay"] == 0
def test_lupa_kartu_menolak_plat_tidak_terdaftar(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.post(
        "/api/v1/lupa-kartu",
        auth=("satpam", "test123"),
        json={"plat_nomor": "B 9999 XYZ"},
    )

    assert response.status_code == 404


def test_force_checkout_menolak_log_tidak_ditemukan(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.post(
        "/api/v1/force-checkout",
        auth=("satpam", "test123"),
        json={
            "log_id": 9999,
            "catatan": "Pengujian kendaraan",
        },
    )

    assert response.status_code == 404


def test_force_checkout_menolak_sesi_yang_sudah_selesai(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    # Masuk.
    kirim_tap(client, "A1B2C3D4")

    # Keluar normal.
    kirim_tap(client, "A1B2C3D4")

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))
        log_id = log.id

    # Mencoba force checkout untuk sesi yang sudah selesai.
    response = client.post(
        "/api/v1/force-checkout",
        auth=("satpam", "test123"),
        json={
            "log_id": log_id,
            "catatan": "Percobaan kedua",
        },
    )

    assert response.status_code == 404


def test_admin_tanpa_login_ditolak(client):
    response = client.get("/api/v1/admin/pengguna")

    assert response.status_code == 401


def test_unduh_csv_riwayat_parkir(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    kirim_tap(client, "A1B2C3D4")

    response = client.get(
        "/api/v1/log.csv",
        auth=("satpam", "test123"),
    )

    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    assert "Pengguna Pengujian" in response.text

def test_websocket_menolak_tiket_palsu(client):
    with client.websocket_connect("/ws") as ws:
        ws.send_text("TIKET-PALSU")

        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()

        assert exc.value.code == 1008


def test_websocket_menolak_tiket_kedaluwarsa(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.post(
        "/api/v1/ws-ticket",
        auth=("satpam", "test123"),
    )

    assert response.status_code == 200

    ticket = response.json()["ticket"]

    # Simulasikan tiket sudah kedaluwarsa.
    main.ws_tickets[ticket] = main.clock.monotonic() - 1

    with client.websocket_connect("/ws") as ws:
        ws.send_text(ticket)

        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()

        assert exc.value.code == 1008


def test_websocket_menolak_tiket_yang_dipakai_ulang(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.post(
        "/api/v1/ws-ticket",
        auth=("satpam", "test123"),
    )

    assert response.status_code == 200
    ticket = response.json()["ticket"]

    # Penggunaan pertama harus berhasil.
    with client.websocket_connect("/ws") as ws:
        ws.send_text(ticket)

        konfirmasi = ws.receive_json()

        assert konfirmasi == {"type": "authenticated"}
        assert ticket not in main.ws_tickets

    # Penggunaan kedua harus ditolak.
    with client.websocket_connect("/ws") as ws:
        ws.send_text(ticket)

        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()

        assert exc.value.code == 1008

def test_password_hash_menggunakan_salt_acak():
    password = "PasswordPengujian123!"

    hash_pertama = main.hp(password)
    hash_kedua = main.hp(password)

    assert hash_pertama != hash_kedua

    assert main.verify_password(password, hash_pertama)
    assert main.verify_password(password, hash_kedua)

    assert not main.verify_password(
        "password-salah",
        hash_pertama,
    )


def test_login_migrasi_hash_password_lama(
    client, testing_session_local
):
    username = "admin_lama"
    password = "PasswordLama123!"

    hash_lama = main.hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        b"elogbook",
        100_000,
    ).hex()

    with testing_session_local() as db:
        db.add(
            main.Petugas(
                username=username,
                password_hash=hash_lama,
                nama="Admin Lama",
                role="ADMIN_IT",
                aktif=True,
            )
        )
        db.commit()

    response = client.get(
        "/api/v1/admin/pengguna",
        auth=(username, password),
    )

    assert response.status_code == 200

    with testing_session_local() as db:
        petugas = db.scalar(
            select(main.Petugas).where(
                main.Petugas.username == username
            )
        )

        assert petugas.password_hash != hash_lama
        assert petugas.password_hash.startswith("pbkdf2_sha256$")
        assert main.verify_password(
            password,
            petugas.password_hash,
        )

def test_ws_ticket_tanpa_login_ditolak(client):
    response = client.post("/api/v1/ws-ticket")

    assert response.status_code == 401


def test_halaman_terproteksi_redirect_ke_login(client):
    pos = client.get("/pos", follow_redirects=False)
    admin = client.get("/admin", follow_redirects=False)
    login_page = client.get("/login")

    assert pos.status_code == 303
    assert pos.headers["location"] == "/login?next=/pos"
    assert admin.status_code == 303
    assert admin.headers["location"] == "/login?next=/admin"
    assert login_page.status_code == 200
    assert "text/html" in login_page.headers["content-type"]
    assert "loginForm" in login_page.text


def test_login_salah_tanpa_header_basic(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    response = client.post(
        "/api/v1/login",
        json={"username": "satpam", "password": "salah"},
    )

    assert response.status_code == 401
    assert "www-authenticate" not in response.headers


def test_login_sesi_admin_dan_logout(client, testing_session_local):
    buat_petugas(testing_session_local, "admin", "ADMIN_IT")
    buat_pengguna(testing_session_local)

    res = client.post(
        "/api/v1/login",
        json={"username": "admin", "password": "test123", "next": "https://evil.example"},
    )
    assert res.status_code == 200
    assert res.json()["redirect"] == "/admin"
    assert main.SESSION_COOKIE in res.cookies

    assert client.get("/admin").status_code == 200
    assert client.get("/api/v1/admin/pengguna").status_code == 200
    assert client.get("/api/v1/auth/me").json()["username"] == "admin"
    assert client.post("/api/v1/tap", json={"device_code": "POS-01", "uid": "A1B2C3D4"}).status_code == 200

    out = client.post("/api/v1/logout")
    assert out.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_sesi_satpam_terbatas_ke_pos(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")

    res = client.post(
        "/api/v1/login",
        json={"username": "satpam", "password": "test123", "next": "/admin"},
    )
    assert res.status_code == 200
    assert res.json()["redirect"] == "/pos"
    assert client.get("/pos").status_code == 200
    assert client.get("/admin").status_code == 403
    assert client.get("/api/v1/admin/pengguna").status_code == 403


def test_pos_cek_nim_ada_dan_tidak_ada(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    ada = client.get(
        "/api/v1/pos/cek-nim",
        auth=("satpam", "test123"),
        params={"nim": "test001"},
    )
    assert ada.status_code == 200
    data = ada.json()
    assert data["ada"] is True
    assert data["bisa_diproses"] is True
    assert data["sedang_di_dalam"] is False
    assert data["nama"] == "Pengguna Pengujian"
    assert data["plat"] == "B 1234 XYZ"

    tidak = client.get(
        "/api/v1/pos/cek-nim",
        auth=("satpam", "test123"),
        params={"nim": "99999999"},
    )
    assert tidak.status_code == 200
    assert tidak.json()["ada"] is False


def test_pos_manual_nim_masuk_dan_keluar(client, testing_session_local):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local)

    masuk = client.post(
        "/api/v1/pos/manual-nim",
        auth=("satpam", "test123"),
        json={
            "nomor_induk": "TEST001",
            "nama": "Nama Konfirmasi",
            "plat_nomor": "B 7788 ABC",
            "jenis": "MOTOR",
        },
    )
    assert masuk.status_code == 200
    assert masuk.json()["action"] == "check_in"
    assert masuk.json()["nama"] == "Nama Konfirmasi"
    assert masuk.json()["plat"] == "B 7788 ABC"

    cek = client.get(
        "/api/v1/pos/cek-nim",
        auth=("satpam", "test123"),
        params={"nim": "TEST001"},
    )
    assert cek.status_code == 200
    assert cek.json()["sedang_di_dalam"] is True

    keluar = client.post(
        "/api/v1/pos/manual-nim",
        auth=("satpam", "test123"),
        json={
            "nomor_induk": "TEST001",
            "nama": "Nama Konfirmasi",
            "plat_nomor": "B 7788 ABC",
            "jenis": "MOTOR",
        },
    )
    assert keluar.status_code == 200
    assert keluar.json()["action"] == "check_out"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))
        assert log.status == "SELESAI"
        assert log.metode == "LUPA_KARTU"
        assert log.petugas_keluar == "satpam"


def test_pos_manual_nim_ditolak_jika_tidak_ada_atau_nonaktif(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_pengguna(testing_session_local, aktif=False)

    kosong = client.post(
        "/api/v1/pos/manual-nim",
        auth=("satpam", "test123"),
        json={
            "nomor_induk": "TIDAKADA",
            "nama": "Budi",
            "plat_nomor": "B 1111 AAA",
        },
    )
    assert kosong.status_code == 404

    nonaktif = client.post(
        "/api/v1/pos/manual-nim",
        auth=("satpam", "test123"),
        json={
            "nomor_induk": "TEST001",
            "nama": "Budi",
            "plat_nomor": "B 1234 XYZ",
        },
    )
    assert nonaktif.status_code == 403


def test_pos_cek_nim_tanpa_login_ditolak(client):
    assert client.get("/api/v1/pos/cek-nim", params={"nim": "TEST001"}).status_code == 401


def test_member_daftar_login_dashboard_dan_verifikasi_plat_berbeda(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_petugas(testing_session_local, "admin", "ADMIN_IT")

    # 1. Civitas mendaftar lewat portal sekaligus membuat akun member.
    res_daftar = client.post(
        "/api/v1/portal/daftar",
        json={
            "nama": "Nadia Mahasiswa",
            "peran": "MAHASISWA",
            "nomor_induk": "20260001",
            "plat_nomor": "B 1122 RNW",
            "jenis": "MOTOR",
            "password": "password123",
        },
    )
    assert res_daftar.status_code == 201
    assert res_daftar.json()["akun_member_dibuat"] is True

    # Admin menyetujui pendaftaran.
    with testing_session_local() as db:
        u = db.scalar(select(main.Pengguna).where(main.Pengguna.nomor_induk == "20260001"))
        uid = u.id
    assert (
        client.patch(
            f"/api/v1/admin/pengguna/{uid}",
            auth=("admin", "test123"),
            json={"status_verifikasi": "DISETUJUI"},
        ).status_code
        == 200
    )

    # 2. POS mencatat masuk manual NIM dengan plat berbeda -> buat notifikasi verifikasi.
    masuk = client.post(
        "/api/v1/pos/manual-nim",
        auth=("satpam", "test123"),
        json={
            "nomor_induk": "20260001",
            "nama": "Nadia Mahasiswa",
            "plat_nomor": "B 9988 ZZZ",
            "jenis": "MOTOR",
        },
    )
    assert masuk.status_code == 200
    assert masuk.json()["perlu_verifikasi_member"] is True
    notif_id = masuk.json()["notifikasi_id"]
    assert notif_id is not None

    # 3. Member login pakai NIM -> diarahkan ke /member dan tidak bisa akses /admin.
    login = client.post(
        "/api/v1/login",
        json={"username": "20260001", "password": "password123"},
    )
    assert login.status_code == 200
    assert login.json()["role"] == "MEMBER"
    assert login.json()["redirect"] == "/member"
    assert client.get("/member").status_code == 200
    assert client.get("/api/v1/admin/pengguna").status_code == 401

    # 4. Member melihat dashboard berisi profil, statistik jam parkir, dan notifikasi menunggu.
    dash = client.get("/api/v1/member/dashboard")
    assert dash.status_code == 200
    body = dash.json()
    assert body["profil"]["nomor_induk"] == "20260001"
    assert body["statistik"]["total_kunjungan"] == 1
    assert body["statistik"]["sedang_di_dalam"] is True
    assert body["statistik"]["jumlah_verifikasi_menunggu"] == 1
    assert body["verifikasi_menunggu"][0]["plat_input"] == "B 9988 ZZZ"
    assert body["verifikasi_menunggu"][0]["plat_terdaftar"] == "B 1122 RNW"

    # 5. Member mengonfirmasi bahwa itu memang dirinya.
    jawab = client.post(
        f"/api/v1/member/verifikasi/{notif_id}",
        json={"aksi": "KONFIRMASI"},
    )
    assert jawab.status_code == 200
    assert jawab.json()["status"] == "DIKONFIRMASI"

    # Notifikasi sudah tidak menunggu.
    dash2 = client.get("/api/v1/member/dashboard").json()
    assert dash2["statistik"]["jumlah_verifikasi_menunggu"] == 0
    assert len(dash2["riwayat_verifikasi"]) == 1

    # Double-answer ditolak.
    ulang = client.post(
        f"/api/v1/member/verifikasi/{notif_id}",
        json={"aksi": "TOLAK"},
    )
    assert ulang.status_code == 409


def test_member_bisa_menolak_plat_berbeda_dan_terisolasi(
    client, testing_session_local
):
    buat_petugas(testing_session_local, "satpam", "SATPAM")
    buat_petugas(testing_session_local, "admin", "ADMIN_IT")
    buat_pengguna(testing_session_local)

    with testing_session_local() as db:
        u = db.scalar(select(main.Pengguna).where(main.Pengguna.nomor_induk == "TEST001"))
        pid = u.id

    # Admin membuatkan akun member.
    res_m = client.post(
        f"/api/v1/admin/pengguna/{pid}/akun-member",
        auth=("admin", "test123"),
        json={"password": "memberpass"},
    )
    assert res_m.status_code == 200

    masuk = client.post(
        "/api/v1/pos/manual-nim",
        auth=("satpam", "test123"),
        json={
            "nomor_induk": "TEST001",
            "nama": "Pengguna Pengujian",
            "plat_nomor": "D 4455 QWE",
            "jenis": "MOTOR",
        },
    )
    notif_id = masuk.json()["notifikasi_id"]

    # Login member dan laporkan "Bukan saya".
    client.post("/api/v1/login", json={"username": "TEST001", "password": "memberpass"})
    tolak = client.post(
        f"/api/v1/member/verifikasi/{notif_id}",
        json={"aksi": "TOLAK", "catatan": "Saya sedang di rumah"},
    )
    assert tolak.status_code == 200
    assert tolak.json()["status"] == "DITOLAK"

    with testing_session_local() as db:
        log = db.scalar(select(main.Log))
        assert "ALERT MEMBER: BUKAN SAYA" in log.catatan
        assert "Saya sedang di rumah" in log.catatan


def test_member_dashboard_tanpa_login_ditolak(client):
    assert client.get("/api/v1/member/dashboard").status_code == 401
    assert client.get("/member", follow_redirects=False).status_code == 303



