"""FastAPI server for Batch Encryption file system."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

# Cho phép chạy trực tiếp `python app/main.py`: thêm thư mục gốc dự án vào sys.path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response

from app.admin_routes import router as admin_router
from app.audit_routes import router as audit_router
from app.auth.bootstrap import seed_default_accounts
from app.auth.database import init_db
from app.auth.deps import get_current_user, require_permission
from app.auth.middleware import JWTAuthMiddleware
from app.auth.models import Role, UserRecord
from app.auth.rbac import Permission
from app.auth.routes import router as auth_router
from app.keys.routes import router as keys_router
from app.file_secrets import save_file_secrets
from app.requests.database import init_requests_db
from app.requests.routes import router as requests_router
from app.storage import audit as audit_db
from app.storage import batches as batch_db
from app.storage.crypto_profiles import init_crypto_profiles_schema
from app.storage.schema import init_storage_schema
from app.websocket_hub import hub, user_id_from_token
from core.batch_encryption import BEKeys, pre_dec
from core.batch_threshold import BTEPartyKey, BTEPublic, bte_encrypt
from core.file_crypto import (
    BatchFilePackage,
    EncryptedFileEntry,
    _encrypt_file_payload,
    _wrap_to_gt,
    all_batch_ciphertexts,
    batch_decrypt_files,
    batch_encrypt_files,
    compute_sbk_from_secret,
    load_package_json,
    per_file_encrypt_be,
    per_file_encrypt_bte,
    per_file_encrypt_bte_profile,
    threshold_decrypt_files,
    threshold_decrypt_from_shares,
)

app = FastAPI(title="Batch Encryption File System", version="2.0.0")

STATIC_DIR = Path(__file__).parent / "static"
DATA_DIR = Path(__file__).parent.parent / "data"
DATA_DIR.mkdir(exist_ok=True)
PACKAGES_DIR = DATA_DIR / "packages"
PACKAGES_DIR.mkdir(exist_ok=True)

app.add_middleware(JWTAuthMiddleware)
app.include_router(auth_router)
app.include_router(requests_router)
app.include_router(admin_router)
app.include_router(keys_router)
app.include_router(audit_router)


@app.on_event("startup")
async def on_startup() -> None:
    init_db()
    init_requests_db()
    init_storage_schema()
    init_crypto_profiles_schema()
    seed_default_accounts()

from fastapi.staticfiles import StaticFiles

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# In-memory session store (demo)
_sessions: dict[str, dict] = {}


def _persist_session(session_id: str, sess: dict) -> None:
    """Lưu snapshot session ra đĩa — User vẫn Enc/Gửi yêu cầu khi RAM mất."""
    snapshot = {
        "mode": sess["mode"],
        "public": sess["public"],
        "secret": sess["secret"],
        "owner_id": sess.get("owner_id"),
        "package_path": sess.get("package_path"),
    }
    (DATA_DIR / f"{session_id}_session.json").write_text(
        json.dumps(snapshot, indent=2), encoding="utf-8"
    )
    (DATA_DIR / f"{session_id}_secret.json").write_text(
        json.dumps(sess["secret"], indent=2), encoding="utf-8"
    )


def discover_session_ids() -> list[str]:
    """Tất cả session_id có trên RAM hoặc đĩa."""
    ids: set[str] = set(_sessions.keys())
    if DATA_DIR.is_dir():
        for path in DATA_DIR.glob("*_session.json"):
            ids.add(path.name.replace("_session.json", ""))
        for path in DATA_DIR.glob("*_secret.json"):
            ids.add(path.name.replace("_secret.json", ""))
    return sorted(ids)


def restore_session(session_id: str) -> dict | None:
    sid = (session_id or "").strip()
    if not sid:
        return None
    if sid in _sessions:
        return _sessions[sid]
    path = DATA_DIR / f"{sid}_session.json"
    if path.is_file():
        sess = json.loads(path.read_text(encoding="utf-8"))
        _sessions[sid] = sess
        return sess
    return _restore_session_legacy(sid)


def _restore_session_legacy(sid: str) -> dict | None:
    """Khôi phục session cũ chỉ có secret.json + encrypted.json."""
    secret_path = DATA_DIR / f"{sid}_secret.json"
    if not secret_path.is_file():
        return None
    secret = json.loads(secret_path.read_text(encoding="utf-8"))
    enc_path = DATA_DIR / f"{sid}_encrypted.json"
    if isinstance(secret.get("parties"), list):
        sess: dict = {"secret": secret, "owner_id": None, "mode": "bte"}
    else:
        sess = {"secret": secret, "owner_id": None, "mode": "be"}
    if enc_path.is_file():
        pkg = json.loads(enc_path.read_text(encoding="utf-8"))
        sess["mode"] = pkg.get("mode", "be")
        sess["package_path"] = str(enc_path)
        if sess["mode"] == "be":
            sess["public"] = pkg.get("public_keys", {}).get("ek", secret)
        else:
            sess["public"] = {
                "ell": pkg.get("ell", 8),
                "n": pkg.get("public_keys", {}).get("n"),
                "t": pkg.get("public_keys", {}).get("t"),
                "ek": pkg.get("public_keys", {}).get("ek"),
                "vk": pkg.get("public_keys", {}).get("vk"),
            }
    else:
        sess["public"] = secret
    _sessions[sid] = sess
    _persist_session(sid, sess)
    return sess


def _persist_session_secret(session_id: str, secret: dict) -> None:
    path = DATA_DIR / f"{session_id}_secret.json"
    path.write_text(json.dumps(secret, indent=2), encoding="utf-8")


@app.get("/")
async def root():
    return RedirectResponse("/login")


@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return (STATIC_DIR / "login.html").read_text(encoding="utf-8")


@app.get("/app", response_class=HTMLResponse)
async def app_page():
    return (STATIC_DIR / "index.html").read_text(encoding="utf-8")


@app.websocket("/ws/notifications")
async def ws_notifications(websocket: WebSocket, token: str = Query(...)):
    uid = user_id_from_token(token)
    if not uid:
        await websocket.close(code=4401)
        return
    await hub.connect(websocket, uid)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(websocket, uid)


@app.get("/api/batches")
async def api_list_batches(user: UserRecord = Depends(get_current_user)):
    if user.role == Role.ADMIN:
        items = batch_db.list_all_batches()
    else:
        items = batch_db.list_batches_for_user(user.id)
    return {"batches": [b.to_dict() for b in items]}


@app.post("/api/setup")
async def api_setup(
    ell: int = Form(8),
    mode: str = Form("be"),
    n: int = Form(5),
    t: int = Form(3),
    user: UserRecord = Depends(require_permission(Permission.SETUP)),
):
    if ell < 1 or ell > 32:
        raise HTTPException(400, "ell phải từ 1 đến 32")
    if mode == "bte":
        if t > n:
            raise HTTPException(400, "t phải <= n")
        from core.batch_threshold import threshold_setup

        pub, sec = threshold_setup(ell, n, t)
        sid = os.urandom(8).hex()
        _sessions[sid] = {
            "mode": "bte",
            "public": pub.to_dict(),
            "secret": {
                "ek": sec.ek.to_dict(),
                "parties": [p.to_dict() for p in sec.parties],
            },
            "owner_id": user.id,
        }
        _persist_session(sid, _sessions[sid])
        audit_db.log_audit(
            "crypto.setup",
            actor_id=user.id,
            actor_username=user.username,
            actor_role=user.role.value,
            target_type="session",
            target_id=sid,
            details={"mode": "bte", "ell": ell, "n": n, "t": t},
        )
        return {
            "session_id": sid,
            "mode": "bte",
            "ell": ell,
            "n": n,
            "t": t,
            "ek": pub.ek.to_dict(),
            "secret_download_url": f"/api/export-secret/{sid}",
        }
    from core.batch_encryption import setup

    ek_pub, ek_sec = setup(ell)
    sid = os.urandom(8).hex()
    _sessions[sid] = {
        "mode": "be",
        "public": ek_pub.to_dict(),
        "secret": ek_sec.to_dict(),
        "owner_id": user.id,
    }
    _persist_session(sid, _sessions[sid])
    audit_db.log_audit(
        "crypto.setup",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type="session",
        target_id=sid,
        details={"mode": "be", "ell": ell},
    )
    return {
        "session_id": sid,
        "mode": "be",
        "ell": ell,
        "ek": ek_pub.to_dict(),
        "secret_download_url": f"/api/export-secret/{sid}",
    }


@app.get("/api/session/{session_id}/check")
async def api_check_session(
    session_id: str,
    _: UserRecord = Depends(get_current_user),
):
    """User kiểm tra session_id còn hợp lệ trước khi mã hóa."""
    sid = session_id.strip()
    sess = restore_session(sid)
    if not sess:
        raise HTTPException(404, "Session không tồn tại — nhờ Admin tạo lại")
    pkg_path = DATA_DIR / f"{sid}_encrypted.json"
    batch = batch_db.get_batch_by_session(sid)
    has_pkg = bool(sess.get("package_path")) or pkg_path.is_file() or batch
    return {
        "ok": True,
        "session_id": sid,
        "mode": sess.get("mode"),
        "ell": sess.get("public", {}).get("ell"),
        "has_package": bool(has_pkg),
    }


@app.get("/api/crypto/options")
async def list_crypto_encrypt_options(
    _: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    """Tùy chọn mã hóa: BE (không cần profile) và danh sách BTE profile sẵn sàng."""
    from app.storage import crypto_profiles as cp_db

    be_ell_max = 32
    all_profiles = cp_db.list_profiles(ready_only=False)
    ready = [p for p in all_profiles if p.msk_wiped]
    pending = []
    for p in all_profiles:
        if p.msk_wiped:
            continue
        pending.append(
            {
                "id": p.id,
                "label": p.label or p.id,
                "n": p.n,
                "t": p.t,
                "shares_assigned": cp_db.count_profile_shares(p.id),
                "msk_wiped": False,
            }
        )
    return {
        "be": {
            "mode": "be",
            "label": "Batch Encryption (BE)",
            "ell_max": be_ell_max,
            "description": "Mã hóa lô — Admin tạo sbk khi giải mã",
        },
        "bte_profiles": [p.to_public_dict() for p in ready],
        "bte_pending": pending,
    }


@app.get("/api/crypto/profiles")
async def list_ready_crypto_profiles(
    _: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    """User: danh sách profile BTE sẵn sàng (MSK đã xóa)."""
    from app.storage.crypto_profiles import list_profiles

    return {
        "profiles": [p.to_public_dict() for p in list_profiles(ready_only=True)],
    }


@app.post("/api/encrypt")
async def api_encrypt(
    mode: str = Form("bte"),
    profile_id: str | None = Form(None),
    files: list[UploadFile] = File(...),
    user: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    enc_mode = (mode or "bte").strip().lower()
    if enc_mode not in ("be", "bte"):
        raise HTTPException(400, "Chế độ mã hóa phải là be hoặc bte")

    file_data: list[tuple[str, bytes]] = []
    for f in files:
        content = await f.read()
        file_data.append((f.filename or "file.bin", content))

    if not file_data:
        raise HTTPException(400, "Chọn ít nhất 1 file")

    be_ell_max = 32

    if enc_mode == "be":
        if len(file_data) > be_ell_max:
            raise HTTPException(400, f"Tối đa {be_ell_max} file mỗi lô")
        pkg, file_secrets = per_file_encrypt_be(file_data)
        package_id = f"PKG-{os.urandom(4).hex().upper()}"
        save_file_secrets(package_id, pkg.mode, file_secrets)
        pkg_path = PACKAGES_DIR / f"{package_id}.json"
        pkg_dict = pkg.to_dict()
        pkg_dict["package_ref"] = package_id
        pkg_path.write_text(json.dumps(pkg_dict, indent=2), encoding="utf-8")
        batch_db.register_batch(
            session_id=package_id,
            owner_id=user.id,
            mode=pkg.mode,
            ell=pkg.ell,
            package_path=pkg_path,
            file_count=len(file_data),
        )
        audit_db.log_audit(
            "crypto.encrypt",
            actor_id=user.id,
            actor_username=user.username,
            actor_role=user.role.value,
            target_type="encrypted_batch",
            target_id=package_id,
            details={
                "file_count": len(file_data),
                "mode": "be",
                "filenames": [n for n, _ in file_data],
            },
        )
        return {
            "ok": True,
            "package_id": package_id,
            "mode": "be",
            "files_encrypted": len(file_data),
            "package": pkg.to_dict(),
            "download_url": f"/api/download/package/{package_id}",
        }

    from app.storage.crypto_profiles import get_profile

    pid = (profile_id or "").strip()
    if not pid:
        raise HTTPException(400, "BTE cần chọn profile")
    profile = get_profile(pid)
    if not profile:
        raise HTTPException(404, "Profile không tồn tại")
    if not profile.msk_wiped:
        raise HTTPException(
            400,
            "Profile chưa sẵn sàng — liên hệ Admin để hoàn tất thiết lập BTE",
        )
    if len(file_data) > profile.ell_max:
        raise HTTPException(400, f"Tối đa {profile.ell_max} file mỗi lô")

    pkg = per_file_encrypt_bte_profile(file_data, profile.public, profile.id)
    package_id = f"PKG-{os.urandom(4).hex().upper()}"
    pkg_path = PACKAGES_DIR / f"{package_id}.json"
    pkg_dict = pkg.to_dict()
    pkg_dict["package_ref"] = package_id
    pkg_path.write_text(json.dumps(pkg_dict, indent=2), encoding="utf-8")

    batch_db.register_batch(
        session_id=package_id,
        owner_id=user.id,
        mode=pkg.mode,
        ell=pkg.ell,
        package_path=pkg_path,
        file_count=len(file_data),
        n_parties=profile.n,
        t_threshold=profile.t,
    )
    audit_db.log_audit(
        "crypto.encrypt",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role.value,
        target_type="encrypted_batch",
        target_id=package_id,
        details={
            "file_count": len(file_data),
            "mode": pkg.mode,
            "profile_id": profile.id,
            "filenames": [n for n, _ in file_data],
        },
    )

    return {
        "ok": True,
        "package_id": package_id,
        "mode": "bte",
        "profile_id": profile.id,
        "files_encrypted": len(file_data),
        "package": pkg.to_dict(),
        "download_url": f"/api/download/package/{package_id}",
    }


@app.post("/api/predec")
async def api_predec(
    session_id: str = Form(...),
    user: UserRecord = Depends(require_permission(Permission.PREDEC)),
):
    sess = _sessions.get(session_id)
    if not sess or "package_path" not in sess:
        raise HTTPException(404, "Chưa có gói mã hóa")

    pkg = BatchFilePackage.from_dict(json.loads(Path(sess["package_path"]).read_text(encoding="utf-8")))

    if sess["mode"] == "be":
        if user.role == Role.VALIDATOR:
            raise HTTPException(403, "Validator chỉ tạo PreDec share cho BTE")
        sk = BEKeys.from_dict(sess["secret"])
        cts = all_batch_ciphertexts(pkg)
        sbk = pre_dec(sk, cts)
        if not sbk:
            raise HTTPException(400, "PreDec thất bại — NIZK không hợp lệ")
        return {"sbk": sbk, "size": "1 group element (G1)"}

    from core.batch_threshold import pre_dec_share

    ek = BEKeys.from_dict(sess["secret"]["ek"])
    cts = all_batch_ciphertexts(pkg)
    t_need = pkg.public_keys.get("t", sess["public"].get("t", 3))
    n_total = pkg.public_keys.get("n", sess["public"].get("n", 5))

    if user.role == Role.VALIDATOR:
        pid = user.party_id
        if not pid:
            raise HTTPException(400, "Validator chưa có party_id")
        ek_sum = BEKeys.from_dict(pkg.public_keys["ek"]).ek_sum
        if user.party_key_json:
            party = _validator_party_key(user)
            item = _bte_share_for_party(pkg, party, ek_sum)
        else:
            pmap = {p["party_id"]: BTEPartyKey.from_dict(p) for p in sess["secret"]["parties"]}
            if pid not in pmap:
                raise HTTPException(400, f"Party {pid} không có trong session")
            item = _bte_share_for_party(pkg, pmap[pid], ek_sum)
        if not item:
            raise HTTPException(400, "Không tạo được share cho party của bạn")
        return {
            "shares": [item],
            "count": 1,
            "t": t_need,
            "n": n_total,
            "hint": f"Share party {pid} — gửi cho user để ghép giải mã",
        }

    shares = []
    for pdict in sess["secret"]["parties"]:
        p = BTEPartyKey.from_dict(pdict)
        s = pre_dec_share(ek.ek_sum, p, cts)
        if s:
            shares.append({"party_id": p.party_id, "share": s})
    return {
        "shares": shares,
        "count": len(shares),
        "t": t_need,
        "n": n_total,
        "hint": f"Chon it nhat {t_need} party o Buoc 4 de giai ma",
    }

@app.post("/api/decrypt")
async def api_decrypt(
    session_id: str = Form(...),
    sbk: str = Form(""),
    party_ids: str = Form(""),
    shares: str = Form(""),
    user: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    sess = _sessions.get(session_id)
    if not sess or "package_path" not in sess:
        raise HTTPException(404, "Chưa có gói mã hóa")

    pkg = BatchFilePackage.from_dict(json.loads(Path(sess["package_path"]).read_text(encoding="utf-8")))

    try:
        if sess["mode"] == "be":
            if user.role == Role.USER:
                sbk_clean = sbk.strip()
                if not sbk_clean:
                    raise HTTPException(400, "User cần sbk từ admin/validator (Bước 3)")
                decrypted = batch_decrypt_files(pkg, sk=None, sbk=sbk_clean)
            else:
                sk = BEKeys.from_dict(sess["secret"])
                decrypted = batch_decrypt_files(pkg, sk, sbk=sbk or None)
        else:
            if user.role == Role.USER:
                if not shares.strip():
                    raise HTTPException(
                        400,
                        "User cần share từ validator — dán vào ô share thủ công (party_id:share)",
                    )
                ids, share_strings = _parse_manual_share_lines(shares)
                _require_bte_threshold(pkg, len(ids))
                decrypted = threshold_decrypt_from_shares(pkg, ids, share_strings)
            elif shares.strip():
                ids, share_strings = _parse_manual_share_lines(shares)
                _require_bte_threshold(pkg, len(ids))
                decrypted = threshold_decrypt_from_shares(pkg, ids, share_strings)
            else:
                if not party_ids.strip():
                    raise HTTPException(400, "Chon party hoac dan share thu cong")
                ids = [int(x) for x in party_ids.split(",") if x.strip()]
                _require_bte_threshold(pkg, len(ids))
                parties = []
                pmap = {p["party_id"]: BTEPartyKey.from_dict(p) for p in sess["secret"]["parties"]}
                for pid in ids:
                    if pid not in pmap:
                        raise HTTPException(400, f"Party {pid} khong ton tai")
                    parties.append((pid, pmap[pid]))
                decrypted = threshold_decrypt_files(pkg, parties, ids)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc

    out_dir = DATA_DIR / f"{session_id}_decrypted"
    out_dir.mkdir(exist_ok=True)
    for name, data in decrypted:
        safe = Path(name).name
        (out_dir / safe).write_bytes(data)

    zip_path = DATA_DIR / f"{session_id}_decrypted.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in decrypted:
            zf.writestr(Path(name).name, data)

    return {
        "ok": True,
        "files": [{"name": n, "size": len(d)} for n, d in decrypted],
        "download_url": f"/api/download-decrypted/{session_id}",
    }


@app.get("/api/export-secret/{session_id}")
async def export_secret(
    session_id: str,
    _: UserRecord = Depends(require_permission(Permission.EXPORT_SECRET)),
):
    """Tải secret key — LƯU FILE NÀY để giải mã thủ công sau."""
    sess = _sessions.get(session_id)
    if not sess:
        raise HTTPException(404, "Session khong ton tai")
    path = DATA_DIR / f"{session_id}_secret.json"
    path.write_text(json.dumps(sess["secret"], indent=2), encoding="utf-8")
    return FileResponse(path, filename="secret_key.json")


@app.post("/api/predec-manual")
async def api_predec_manual(
    package: UploadFile = File(...),
    secret_key: str = Form(...),
    user: UserRecord = Depends(require_permission(Permission.PREDEC)),
):
    """Nhập secret key tay + gói encrypted_batch.json → trả sbk (copy thủ công)."""
    if user.role == Role.VALIDATOR:
        raise HTTPException(403, "Validator chỉ tạo PreDec share cho BTE")
    try:
        pkg = load_package_json(await package.read())
        if pkg.mode != "be":
            raise ValueError("PreDec thu cong hien chi ho tro mode BE. Chon BE o Setup.")
        sk = BEKeys.from_dict(json.loads(secret_key))
        if not sk.x:
            raise ValueError("secret_key thieu truong x — dung file secret_key.json tu Setup BE")
        sbk = compute_sbk_from_secret(pkg, sk)
        return {"sbk": sbk, "hint": "Copy sbk nay, dan vao buoc giai ma thu cong"}
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/decrypt-manual")
async def api_decrypt_manual(
    package: UploadFile = File(...),
    sbk: str = Form(...),
    _: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    """Upload encrypted_batch.json + nhập sbk tay → giải mã (không cần session)."""
    try:
        pkg = load_package_json(await package.read())
        if pkg.mode != "be":
            raise ValueError("Giai ma thu cong hien chi ho tro mode BE")
        sbk_clean = sbk.strip()
        if not sbk_clean:
            raise ValueError("Nhap sbk")
        if sbk_clean.startswith("{"):
            raise ValueError("Ban dang dan secret_key.json vao o sbk. Hay dan chuoi sbk tu Buoc 3 (bat dau eyJ...)")
        decrypted = batch_decrypt_files(pkg, sk=None, sbk=sbk_clean)
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc

    out_id = os.urandom(8).hex()
    zip_path = DATA_DIR / f"manual_{out_id}_decrypted.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in decrypted:
            zf.writestr(Path(name).name, data)

    return {
        "ok": True,
        "files": [{"name": n, "size": len(d)} for n, d in decrypted],
        "download_url": f"/api/download-manual/{out_id}",
    }


@app.get("/api/download-manual/{out_id}")
async def download_manual(
    out_id: str,
    _: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    path = DATA_DIR / f"manual_{out_id}_decrypted.zip"
    if not path.exists():
        raise HTTPException(404)
    return FileResponse(path, filename="decrypted_files.zip")


def _parse_manual_share_lines(text: str) -> tuple[list[int], list[str]]:
    """Parse manual PreDec shares: one line per party as ``party_id:share``."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("Nhap share thu cong — moi dong: party_id:share")
    if lines[0].startswith("{"):
        raise ValueError("Day la JSON secret_key — tick party hoac dung format id:share tung dong")
    ids: list[int] = []
    shares: list[str] = []
    for i, line in enumerate(lines, start=1):
        if ":" in line:
            pid_s, share = line.split(":", 1)
            ids.append(int(pid_s.strip()))
            shares.append(share.strip())
        elif "=" in line:
            pid_s, share = line.split("=", 1)
            ids.append(int(pid_s.strip()))
            shares.append(share.strip())
        else:
            ids.append(i)
            shares.append(line)
    return ids, shares


def _require_bte_threshold(pkg: BatchFilePackage, got: int) -> None:
    t_need = pkg.public_keys.get("t", 3)
    if got < t_need:
        raise ValueError(
            f"Không thể giải mã — thiếu key party (cần t={t_need}, bạn có {got})"
        )


def _bte_share_for_party(pkg: BatchFilePackage, party: BTEPartyKey, ek_sum: str) -> dict | None:
    from core.batch_threshold import pre_dec_share

    cts = all_batch_ciphertexts(pkg)
    s = pre_dec_share(ek_sum, party, cts)
    if s:
        return {"party_id": party.party_id, "share": s}
    return None


def _validator_party_key(user: UserRecord) -> BTEPartyKey:
    if user.role != Role.VALIDATOR:
        raise HTTPException(403, "Chỉ validator mới dùng party key riêng")
    if not user.party_id or not user.party_key_json:
        raise HTTPException(400, "Validator chưa được admin gán party_id và party_key")
    party = BTEPartyKey.from_dict(json.loads(user.party_key_json))
    if party.party_id != user.party_id:
        raise HTTPException(400, "party_key không khớp party_id của validator")
    return party


def _bte_secret_from_json(secret_key: str) -> dict:
    data = json.loads(secret_key)
    if "parties" not in data:
        raise ValueError("secret_key BTE phai co truong parties — tai secret_key.json tu Setup BTE")
    if "ek" not in data:
        raise ValueError("secret_key BTE phai co truong ek")
    return data


def _bte_predec_shares(pkg: BatchFilePackage, secret_data: dict) -> list[dict]:
    if pkg.mode != "bte":
        raise ValueError("Goi ma hoa khong phai mode BTE")
    from core.batch_threshold import pre_dec_share

    ek = BEKeys.from_dict(secret_data["ek"])
    cts = all_batch_ciphertexts(pkg)
    shares: list[dict] = []
    for pdict in secret_data["parties"]:
        p = BTEPartyKey.from_dict(pdict)
        s = pre_dec_share(ek.ek_sum, p, cts)
        if s:
            shares.append({"party_id": p.party_id, "share": s})
    if not shares:
        raise ValueError("Khong tao duoc share — kiem tra secret_key va encrypted_batch.json cung phien")
    return shares


@app.post("/api/predec-bte-manual")
async def api_predec_bte_manual(
    package: UploadFile = File(...),
    secret_key: str = Form(""),
    user: UserRecord = Depends(require_permission(Permission.PREDEC)),
):
    """Upload encrypted_batch.json + secret_key BTE → PreDec share từng party."""
    try:
        pkg = load_package_json(await package.read())
        t_need = pkg.public_keys.get("t", 3)
        n_total = pkg.public_keys.get("n", 5)

        if user.role == Role.VALIDATOR:
            party = _validator_party_key(user)
            ek_sum = BEKeys.from_dict(pkg.public_keys["ek"]).ek_sum
            item = _bte_share_for_party(pkg, party, ek_sum)
            if not item:
                raise ValueError("Không tạo được share — kiểm tra gói mã hóa và party key")
            return {
                "shares": [item],
                "count": 1,
                "t": t_need,
                "n": n_total,
                "hint": f"Share party {party.party_id} — gửi cho user",
            }

        if not secret_key.strip():
            raise ValueError("Admin cần dán secret_key.json (BTE)")
        secret_data = _bte_secret_from_json(secret_key)
        shares = _bte_predec_shares(pkg, secret_data)
        n_total = pkg.public_keys.get("n", len(shares))
        return {
            "shares": shares,
            "count": len(shares),
            "t": t_need,
            "n": n_total,
        }
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/decrypt-bte-manual")
async def api_decrypt_bte_manual(
    package: UploadFile = File(...),
    secret_key: str = Form(""),
    party_ids: str = Form(""),
    manual_shares: str = Form(""),
    user: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    """Upload encrypted_batch.json + (secret_key + party_ids) hoặc share thủ công → ZIP."""
    try:
        pkg = load_package_json(await package.read())

        if manual_shares.strip():
            ids, share_strings = _parse_manual_share_lines(manual_shares)
            _require_bte_threshold(pkg, len(ids))
            decrypted = threshold_decrypt_from_shares(pkg, ids, share_strings)
        elif secret_key.strip() and party_ids.strip():
            if user.role != Role.ADMIN:
                raise HTTPException(
                    403,
                    "Chỉ admin dùng full secret_key — user dán share từ validator",
                )
            secret_data = _bte_secret_from_json(secret_key)
            ids = [int(x) for x in party_ids.split(",") if x.strip()]
            _require_bte_threshold(pkg, len(ids))
            pmap = {p["party_id"]: BTEPartyKey.from_dict(p) for p in secret_data["parties"]}
            parties = []
            for pid in ids:
                if pid not in pmap:
                    raise ValueError(f"Party {pid} khong ton tai trong secret_key")
                parties.append((pid, pmap[pid]))
            decrypted = threshold_decrypt_files(pkg, parties, ids)
        else:
            raise ValueError(
                "Dan share thu cong (moi dong: party_id:share) hoac secret_key + chon party"
            )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(400, str(exc)) from exc

    out_id = os.urandom(8).hex()
    zip_path = DATA_DIR / f"manual_{out_id}_decrypted.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for name, data in decrypted:
            zf.writestr(Path(name).name, data)

    return {
        "ok": True,
        "files": [{"name": n, "size": len(d)} for n, d in decrypted],
        "download_url": f"/api/download-manual/{out_id}",
    }


@app.get("/api/download/package/{package_id}")
async def download_encrypted_package(
    package_id: str,
    _: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    path = PACKAGES_DIR / f"{package_id.strip()}.json"
    if not path.is_file():
        path = DATA_DIR / f"{package_id.strip()}_encrypted.json"
    if not path.is_file():
        raise HTTPException(404)
    return FileResponse(path, filename="encrypted_batch.json")


@app.get("/api/download/{session_id}")
async def download_encrypted(
    session_id: str,
    _: UserRecord = Depends(require_permission(Permission.ENCRYPT)),
):
    path = DATA_DIR / f"{session_id}_encrypted.json"
    if not path.exists():
        raise HTTPException(404)
    return FileResponse(path, filename="encrypted_batch.json")


@app.get("/api/download-decrypted/{session_id}")
async def download_decrypted(
    session_id: str,
    _: UserRecord = Depends(require_permission(Permission.DECRYPT)),
):
    path = DATA_DIR / f"{session_id}_decrypted.zip"
    if not path.exists():
        raise HTTPException(404)
    return FileResponse(path, filename="decrypted_files.zip")


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


@app.get("/api/info")
async def api_info():
    return {
        "name": "Batch Encryption File System",
        "paper": "Efficient Batch Threshold Encryption Using Partial Fraction Techniques",
        "algorithms": [
            "Setup / Enc / PreDec / Dec (Construction 1)",
            "SE-NIZK (Construction 4)",
            "Batch Threshold Encryption (Construction 2)",
            "Robust BTE with blaming (Construction 3)",
            "Hybrid AES-GCM + BE file encryption",
        ],
        "curve": "BLS12-381",
    }


def _pick_port(candidates: tuple[int, ...] = (8000, 8080, 8765, 8888, 9000)) -> int:
    import socket

    for port in candidates:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run() -> None:
    import webbrowser
    from threading import Timer

    import uvicorn

    host = "127.0.0.1"
    port = _pick_port()
    url = f"http://{host}:{port}/login"

    print("\n  =========================================")
    print("  Batch Encryption File System")
    print(f"  Truy cap: {url}")
    print("  Dung Ctrl+C de tat server")
    print("  =========================================\n")

    Timer(1.0, lambda: webbrowser.open(url)).start()
    # reload=False: on dinh hon tren Windows, tranh treo khi chay python app/main.py
    uvicorn.run(app, host=host, port=port, reload=False)


if __name__ == "__main__":
    run()
