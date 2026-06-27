"""FastAPI server for Batch Encryption file system."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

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
    threshold_decrypt_files,
    threshold_decrypt_from_shares,
)

app = FastAPI(title="Batch Encryption File System", version="1.0.0")

STATIC_DIR = Path(__file__).parent / "static"
DATA_DIR = Path(__file__).parent.parent / "data"
DATA_DIR.mkdir(exist_ok=True)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# In-memory session store (demo)
_sessions: dict[str, dict] = {}


@app.get("/", response_class=HTMLResponse)
async def index():
    return (STATIC_DIR / "index.html").read_text(encoding="utf-8")


@app.post("/api/setup")
async def api_setup(
    ell: int = Form(8),
    mode: str = Form("be"),
    n: int = Form(5),
    t: int = Form(3),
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
        }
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
    _sessions[sid] = {"mode": "be", "public": ek_pub.to_dict(), "secret": ek_sec.to_dict()}
    return {
        "session_id": sid,
        "mode": "be",
        "ell": ell,
        "ek": ek_pub.to_dict(),
        "secret_download_url": f"/api/export-secret/{sid}",
    }


@app.post("/api/encrypt")
async def api_encrypt(
    session_id: str = Form(...),
    files: list[UploadFile] = File(...),
):
    sess = _sessions.get(session_id)
    if not sess:
        raise HTTPException(404, "Session không tồn tại — hãy Setup lại")

    file_data: list[tuple[str, bytes]] = []
    for f in files:
        content = await f.read()
        file_data.append((f.filename or "file.bin", content))

    if len(file_data) > sess.get("public", {}).get("ell", sess.get("secret", {}).get("ell", 8)):
        raise HTTPException(400, "Số file vượt quá batch size")

    if sess["mode"] == "bte":
        sec_data = sess["secret"]
        ek_sec = BEKeys.from_dict(sec_data["ek"])
        parties = [BTEPartyKey.from_dict(p) for p in sec_data["parties"]]
        pub_dict = sess["public"]
        pub = BTEPublic(
            ell=pub_dict["ell"],
            n=pub_dict["n"],
            t=pub_dict["t"],
            ek=BEKeys.from_dict(pub_dict["ek"]),
            vk=pub_dict["vk"],
        )
        entries = []
        for name, data in file_data:
            aes_ct, wrap, _ = _encrypt_file_payload(data)
            ct = bte_encrypt(pub.ek, _wrap_to_gt(wrap))
            entries.append(
                EncryptedFileEntry(
                    filename=name,
                    aes_ciphertext=base64.b64encode(aes_ct).decode(),
                    be_ciphertext=ct.to_dict(),
                )
            )
        pkg = BatchFilePackage(
            version=1,
            mode="bte",
            ell=pub.ell,
            public_keys={"ek": pub.ek.to_dict(), "n": pub.n, "t": pub.t, "vk": pub.vk},
            files=entries,
            threshold_meta={"n": pub.n, "t": pub.t},
        )
    else:
        ek_pub = BEKeys.from_dict(sess["public"])
        ek_sec = BEKeys.from_dict(sess["secret"])
        pkg, _ = batch_encrypt_files(file_data, ell=ek_pub.ell, ek_pub=ek_pub, ek_sec=ek_sec)

    pkg_path = DATA_DIR / f"{session_id}_encrypted.json"
    pkg_path.write_text(json.dumps(pkg.to_dict(), indent=2), encoding="utf-8")
    sess["package_path"] = str(pkg_path)

    return {
        "ok": True,
        "files_encrypted": len(file_data),
        "package": pkg.to_dict(),
        "download_url": f"/api/download/{session_id}",
    }


@app.post("/api/predec")
async def api_predec(session_id: str = Form(...)):
    sess = _sessions.get(session_id)
    if not sess or "package_path" not in sess:
        raise HTTPException(404, "Chưa có gói mã hóa")

    pkg = BatchFilePackage.from_dict(json.loads(Path(sess["package_path"]).read_text(encoding="utf-8")))

    if sess["mode"] == "be":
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
):
    sess = _sessions.get(session_id)
    if not sess or "package_path" not in sess:
        raise HTTPException(404, "Chưa có gói mã hóa")

    pkg = BatchFilePackage.from_dict(json.loads(Path(sess["package_path"]).read_text(encoding="utf-8")))

    try:
        if sess["mode"] == "be":
            sk = BEKeys.from_dict(sess["secret"])
            decrypted = batch_decrypt_files(pkg, sk, sbk=sbk or None)
        else:
            if shares.strip():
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
async def export_secret(session_id: str):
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
):
    """Nhập secret key tay + gói encrypted_batch.json → trả sbk (copy thủ công)."""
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
async def download_manual(out_id: str):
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
    secret_key: str = Form(...),
):
    """Upload encrypted_batch.json + secret_key BTE → PreDec share từng party."""
    try:
        pkg = load_package_json(await package.read())
        secret_data = _bte_secret_from_json(secret_key)
        shares = _bte_predec_shares(pkg, secret_data)
        t_need = pkg.public_keys.get("t", 3)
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
):
    """Upload encrypted_batch.json + (secret_key + party_ids) hoặc share thủ công → ZIP."""
    try:
        pkg = load_package_json(await package.read())

        if manual_shares.strip():
            ids, share_strings = _parse_manual_share_lines(manual_shares)
            _require_bte_threshold(pkg, len(ids))
            decrypted = threshold_decrypt_from_shares(pkg, ids, share_strings)
        elif secret_key.strip() and party_ids.strip():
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


@app.get("/api/download/{session_id}")
async def download_encrypted(session_id: str):
    path = DATA_DIR / f"{session_id}_encrypted.json"
    if not path.exists():
        raise HTTPException(404)
    return FileResponse(path, filename="encrypted_batch.json")


@app.get("/api/download-decrypted/{session_id}")
async def download_decrypted(session_id: str):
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
