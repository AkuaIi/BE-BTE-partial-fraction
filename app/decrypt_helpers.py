"""Helpers giải mã yêu cầu — hỗ trợ per-file và batch legacy."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import HTTPException

from app.file_secrets import get_be_secret, get_bte_party
from app.requests import database as rdb
from app.security.envelope import unseal_json_with_private_key
from app.storage import crypto_profiles as cp_db
from app.storage import validation_keys as vk_db
from core.batch_encryption import BEKeys, BECiphertext, pre_dec
from core.batch_threshold import BTEPartyKey, pre_dec_share
from core.file_crypto import (
    BatchFilePackage,
    decrypt_files_subset,
    decrypt_single_file_bte_robust,
    file_indices,
    get_file_entry,
    is_per_file_package,
    threshold_decrypt_from_shares_robust,
)


@dataclass
class RequestDecryptResult:
    files: list[tuple[str, bytes]]
    blamed_parties: list[int] = field(default_factory=list)
    spare_parties_used: list[int] = field(default_factory=list)
    substitutions: list[dict] = field(default_factory=list)


def _order_shares_primary_first(shares: list[dict]) -> list[dict]:
    def sort_key(s: dict) -> tuple:
        tier = str(s.get("pool_tier") or "primary")
        return (0 if tier == "primary" else 1, str(s.get("created_at") or ""), int(s.get("party_id") or 0))

    return sorted(shares, key=sort_key)


def _decrypt_bte_file_with_spare_pool(
    entry,
    pkg: BatchFilePackage,
    file_shares: list[dict],
    t_need: int,
) -> tuple[tuple[str, bytes], list[int], list[int], list[dict]]:
    """Giải mã 1 file: ưu tiên pool chính, robust loại party lỗi → trám bằng dự phòng."""
    ordered = _order_shares_primary_first(file_shares)
    primary = [s for s in ordered if str(s.get("pool_tier") or "primary") == "primary"]
    spare = [s for s in ordered if str(s.get("pool_tier") or "primary") == "spare"]

    if len(primary) < t_need and len(ordered) < t_need:
        raise HTTPException(
            400,
            f"Chưa đủ khóa chính ({len(primary)}/{t_need}) — cần thêm validator gửi khóa",
        )

    blamed: list[int] = []
    spare_used: list[int] = []
    substitutions: list[dict] = []

    if len(primary) >= t_need:
        p_ids = [int(s["party_id"]) for s in primary]
        p_ss = [str(s["share"]) for s in primary]
        try:
            result, blamed = decrypt_single_file_bte_robust(entry, pkg, p_ids, p_ss)
            if not blamed:
                return result, blamed, spare_used, substitutions
        except Exception:
            blamed = list(p_ids)

    pool = list(primary)
    used_parties = {int(s["party_id"]) for s in pool}
    for s in spare:
        pid = int(s["party_id"])
        if pid not in used_parties:
            pool.append(s)
            used_parties.add(pid)

    if len(pool) < t_need:
        raise HTTPException(
            400,
            f"Không đủ khóa hợp lệ (chính + dự phòng) để giải mã — cần {t_need}",
        )

    pool_ids = [int(s["party_id"]) for s in pool]
    pool_ss = [str(s["share"]) for s in pool]
    result, blamed = decrypt_single_file_bte_robust(entry, pkg, pool_ids, pool_ss)

    primary_parties = {int(s["party_id"]) for s in primary}
    spare_parties = {int(s["party_id"]) for s in spare}
    blamed_set = set(blamed)
    for bp in blamed:
        if bp in primary_parties:
            replacement = next(
                (int(s["party_id"]) for s in spare if int(s["party_id"]) not in blamed_set),
                None,
            )
            if replacement is not None:
                substitutions.append({"blamed_party": bp, "spare_party": replacement})
    spare_used = sorted(pid for pid in pool_ids if pid in spare_parties and pid not in blamed_set)
    return result, sorted(blamed_set), spare_used, substitutions


def parse_selected_files_arg(raw: str | None, pkg: BatchFilePackage) -> list[int]:
    indices = file_indices(pkg)
    if not raw or not str(raw).strip():
        return indices
    try:
        picked = json.loads(raw)
        if not isinstance(picked, list) or not picked:
            return indices
        out = [int(x) for x in picked]
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HTTPException(400, "selected_files không hợp lệ") from exc
    for x in out:
        if x not in indices:
            raise HTTPException(400, f"File #{x} không có trong gói mã hóa")
    return out


def request_targets(req: rdb.DecryptRequest, pkg: BatchFilePackage) -> list[int]:
    return rdb.parse_selected_files(req, file_indices(pkg))


def fulfill_be_sbk(req: rdb.DecryptRequest, pkg: BatchFilePackage) -> str:
    targets = request_targets(req, pkg)
    if is_per_file_package(pkg):
        if not req.session_id:
            raise HTTPException(400, "Thiếu session_id")
        sbk_map: dict[str, str] = {}
        for fi in targets:
            sk = get_be_secret(req.session_id, fi)
            if not sk:
                raise HTTPException(400, f"Thiếu secret cho file #{fi} — mã hóa lại batch")
            entry = get_file_entry(pkg, fi)
            ct = BECiphertext.from_dict(entry.be_ciphertext)
            sbk = pre_dec(sk, [ct])
            if not sbk:
                raise HTTPException(400, f"PreDec thất bại cho file #{fi}")
            sbk_map[str(fi)] = sbk
        return json.dumps(sbk_map)

    if not req.session_id:
        raise HTTPException(400, "Thiếu session_id")
    from app.package_resolver import resolve_session_secret

    secret = resolve_session_secret(req.session_id)
    sk = BEKeys.from_dict(secret)
    from core.file_crypto import all_batch_ciphertexts

    cts = all_batch_ciphertexts(pkg)
    sbk = pre_dec(sk, cts)
    if not sbk:
        raise HTTPException(400, "PreDec thất bại")
    return sbk


def load_profile_party_key_server(profile_id: str, validator_id: int) -> BTEPartyKey:
    """Lấy party key từ mảnh profile đã cấp — không tin party key client gửi."""
    pid = (profile_id or "").strip()
    row = cp_db.get_validator_profile_share(pid, validator_id)
    if not row:
        raise HTTPException(400, "Bạn chưa được cấp mảnh BTE cố định cho profile này")
    private_pem = vk_db.get_validator_private_key(validator_id)
    if not private_pem:
        raise HTTPException(
            400,
            "Chưa có validation private key trên server — nhờ Admin «Cấp key» rồi cấp lại mảnh profile",
        )
    try:
        party = BTEPartyKey.from_dict(unseal_json_with_private_key(private_pem, row["encrypted_payload"]))
    except Exception as exc:
        raise HTTPException(
            400,
            "Không giải mã được mảnh profile — nhờ Admin cấp lại validation key và mảnh BTE",
        ) from exc
    expected_party_id = int(row["party_id"])
    if party.party_id != expected_party_id:
        raise HTTPException(400, "party_id mảnh profile không khớp")
    return party


def resolve_validator_party_key(
    profile_id: str | None,
    validator_id: int,
    party_key_json: str | None,
    user_party_json: str | None,
) -> BTEPartyKey:
    if profile_id:
        return load_profile_party_key_server(profile_id, validator_id)
    party_payload = parse_party_keys(party_key_json, user_party_json)
    if not isinstance(party_payload, BTEPartyKey):
        raise HTTPException(400, "Thiếu party key BTE")
    return party_payload


def prepare_bte_request_shares(
    req: rdb.DecryptRequest,
    pkg: BatchFilePackage,
    validator_id: int,
    *,
    profile_id: str | None,
    party_key_json: str | None = None,
    user_party_json: str | None = None,
) -> dict:
    """Tạo PreDec share cho yêu cầu — chưa lưu DB (validator xem rồi gửi)."""
    party = resolve_validator_party_key(profile_id, validator_id, party_key_json, user_party_json)
    targets = request_targets(req, pkg)
    files_out: list[dict] = []
    for fi in targets:
        entry = get_file_entry(pkg, fi)
        ek_sum = BEKeys.from_dict((entry.public_keys or pkg.public_keys)["ek"]).ek_sum
        ct = BECiphertext.from_dict(entry.be_ciphertext)
        share = pre_dec_share(ek_sum, party, [ct])
        if not share:
            raise HTTPException(400, f"Không tạo được khóa PreDec cho file #{fi}")
        files_out.append(
            {
                "file_index": fi,
                "filename": entry.filename,
                "share": share,
            }
        )
    return {
        "party_id": party.party_id,
        "request_id": req.id,
        "request_code": req.request_code,
        "files": files_out,
        "hint": "Khóa PreDec chỉ dùng cho yêu cầu này — bấm «Gửi khóa» để nộp lên hệ thống",
    }


def submit_prepared_bte_shares(
    req: rdb.DecryptRequest,
    pkg: BatchFilePackage,
    validator_id: int,
    prepared_files: list[dict],
    *,
    profile_id: str | None,
    party_key_json: str | None = None,
    user_party_json: str | None = None,
) -> BTEPartyKey:
    """Gửi share đã tạo — xác minh khớp với tính toán server rồi lưu."""
    if not prepared_files:
        raise HTTPException(400, "Thiếu share cần gửi")
    expected = prepare_bte_request_shares(
        req,
        pkg,
        validator_id,
        profile_id=profile_id,
        party_key_json=party_key_json,
        user_party_json=user_party_json,
    )
    exp_map = {int(f["file_index"]): str(f["share"]) for f in expected["files"]}
    party_id = int(expected["party_id"])
    targets = request_targets(req, pkg)
    pool_tier = "primary"
    for fi in targets:
        if rdb.has_share_from_validator(req.id, validator_id, fi):
            pool_tier = rdb.get_validator_pool_tier(req.id, validator_id) or pool_tier
            continue
        got = next((f for f in prepared_files if int(f.get("file_index", -1)) == int(fi)), None)
        if not got:
            raise HTTPException(400, f"Thiếu share cho file #{fi}")
        share = str(got.get("share") or "")
        if share != exp_map.get(fi):
            raise HTTPException(400, "Share không hợp lệ — bấm «Tạo khóa» lại")
        pool_tier = rdb.add_share(req.id, party_id, validator_id, share, file_index=fi)
    party = resolve_validator_party_key(profile_id, validator_id, party_key_json, user_party_json)
    return party, pool_tier


def parse_party_keys(raw: str | None, user_party_json: str | None) -> dict | BTEPartyKey:
    text = raw or user_party_json
    if not text:
        raise HTTPException(400, "Thiếu party key")
    data = json.loads(text) if isinstance(text, str) else text
    if isinstance(data, dict) and data.get("per_file"):
        return data
    return BTEPartyKey.from_dict(data)


def submit_bte_shares(
    req: rdb.DecryptRequest,
    pkg: BatchFilePackage,
    user_id: int,
    party_payload: dict | BTEPartyKey,
    *,
    force: bool = False,
) -> str:
    """Lưu share; trả về pool_tier ('primary' | 'spare')."""
    targets = request_targets(req, pkg)
    pool_tier = "primary"
    if isinstance(party_payload, dict) and party_payload.get("per_file"):
        keys = party_payload.get("files") or {}
        for fi in targets:
            if not force and rdb.has_share_from_validator(req.id, user_id, fi):
                continue
            raw_party = keys.get(str(fi))
            if not raw_party:
                raise HTTPException(400, f"Thiếu party key cho file #{fi}")
            party = BTEPartyKey.from_dict(raw_party)
            entry = get_file_entry(pkg, fi)
            ek_sum = BEKeys.from_dict((entry.public_keys or pkg.public_keys)["ek"]).ek_sum
            ct = BECiphertext.from_dict(entry.be_ciphertext)
            share = pre_dec_share(ek_sum, party, [ct])
            if not share:
                raise HTTPException(400, f"Không tạo được share cho file #{fi}")
            pool_tier = rdb.add_share(req.id, party.party_id, user_id, share, file_index=fi)
        return pool_tier

    if not isinstance(party_payload, BTEPartyKey):
        party_payload = BTEPartyKey.from_dict(party_payload)  # type: ignore[arg-type]
    party = party_payload
    if is_per_file_package(pkg):
        for fi in targets:
            if not force and rdb.has_share_from_validator(req.id, user_id, fi):
                continue
            entry = get_file_entry(pkg, fi)
            ek_sum = BEKeys.from_dict((entry.public_keys or pkg.public_keys)["ek"]).ek_sum
            ct = BECiphertext.from_dict(entry.be_ciphertext)
            share = pre_dec_share(ek_sum, party, [ct])
            if not share:
                raise HTTPException(400, f"Không tạo được share cho file #{fi}")
            pool_tier = rdb.add_share(req.id, party.party_id, user_id, share, file_index=fi)
        return pool_tier

    from core.file_crypto import all_batch_ciphertexts

    ek_sum = BEKeys.from_dict(pkg.public_keys["ek"]).ek_sum
    cts = all_batch_ciphertexts(pkg)
    share = pre_dec_share(ek_sum, party, cts)
    if not share:
        raise HTTPException(400, "Không tạo được share")
    return rdb.add_share(req.id, party.party_id, user_id, share, file_index=0)


def rebuild_profile_bte_shares(req: rdb.DecryptRequest, pkg: BatchFilePackage) -> None:
    """Tính lại share phê duyệt từ mảnh profile trên server (sửa share client gửi sai)."""
    profile_id = (pkg.profile_id or req.session_id or "").strip()
    if not profile_id or req.mode != "bte":
        return
    validator_ids = {
        int(s["validator_id"])
        for s in rdb.list_shares(req.id)
        if s.get("validator_id") is not None
    }
    if not validator_ids:
        return
    for vid in validator_ids:
        party = load_profile_party_key_server(profile_id, vid)
        submit_bte_shares(req, pkg, vid, party, force=True)


def run_request_decrypt(req: rdb.DecryptRequest, pkg: BatchFilePackage) -> RequestDecryptResult:
    if req.mode == "bte" and (pkg.profile_id or req.session_id):
        rebuild_profile_bte_shares(req, pkg)
    blamed_all: set[int] = set()
    spare_used_all: set[int] = set()
    substitutions_all: list[dict] = []
    targets = request_targets(req, pkg)
    if is_per_file_package(pkg):
        if req.mode == "be":
            if not req.sbk:
                raise HTTPException(400, "Chưa có sbk")
            try:
                sbk_map_raw = json.loads(req.sbk)
                sbk_map = {int(k): v for k, v in sbk_map_raw.items()}
            except (json.JSONDecodeError, TypeError, ValueError):
                raise HTTPException(400, "sbk không hợp lệ") from None
            files = decrypt_files_subset(pkg, targets, sbk_map=sbk_map)
            return RequestDecryptResult(files=files)

        t_need = req.t_required or pkg.public_keys.get("t", 1)
        all_shares = rdb.list_shares(req.id)
        result_files: list[tuple[str, bytes]] = []
        for fi in targets:
            file_shares = [s for s in all_shares if int(s.get("file_index", 0)) == int(fi)]
            entry = get_file_entry(pkg, fi)
            file_result, blamed, spare_used, subs = _decrypt_bte_file_with_spare_pool(
                entry, pkg, file_shares, t_need
            )
            result_files.append(file_result)
            blamed_all.update(blamed)
            spare_used_all.update(spare_used)
            substitutions_all.extend(subs)
        return RequestDecryptResult(
            files=result_files,
            blamed_parties=sorted(blamed_all),
            spare_parties_used=sorted(spare_used_all),
            substitutions=substitutions_all,
        )

    if req.mode == "be":
        if not req.sbk:
            raise HTTPException(400, "Chưa có sbk")
        files = decrypt_files_subset(pkg, targets, sbk=req.sbk)
        return RequestDecryptResult(files=files)

    shares = _order_shares_primary_first(rdb.list_shares(req.id))
    t_need = req.t_required or pkg.public_keys.get("t", 3)
    primary = [s for s in shares if str(s.get("pool_tier") or "primary") == "primary"]
    if len(primary) < t_need and len(shares) < t_need:
        raise HTTPException(400, f"Chưa đủ khóa chính ({len(primary)}/{t_need})")
    ids = [int(s["party_id"]) for s in shares]
    share_strings = [str(s["share"]) for s in shares]
    files, blamed = threshold_decrypt_from_shares_robust(pkg, ids, share_strings)
    spare_parties = {int(s["party_id"]) for s in shares if str(s.get("pool_tier")) == "spare"}
    spare_used = sorted(pid for pid in ids if pid in spare_parties and pid not in set(blamed))
    wanted = {int(i) for i in targets}
    out = []
    for i, item in enumerate(files, start=1):
        if i in wanted:
            out.append(item)
    if not out:
        raise ValueError("Không có file nào khớp chỉ số đã chọn")
    return RequestDecryptResult(
        files=out,
        blamed_parties=sorted(set(blamed)),
        spare_parties_used=spare_used,
    )


def build_per_file_delivery_payload(
    session_id: str,
    party_id: int,
    request_id: int | None,
) -> dict:
    if not request_id:
        raise HTTPException(400, "Cần request_id cho gói per-file")
    req = rdb.get_request_by_id(request_id)
    if not req or not req.package_path:
        raise HTTPException(400, "Yêu cầu không hợp lệ")
    pkg = BatchFilePackage.from_dict(json.loads(Path(req.package_path).read_text(encoding="utf-8")))
    if not is_per_file_package(pkg):
        raise HTTPException(400, "Yêu cầu không dùng mã hóa per-file")
    targets = request_targets(req, pkg)
    keys: dict[str, dict] = {}
    for fi in targets:
        party = get_bte_party(session_id, fi, party_id)
        if not party:
            raise HTTPException(400, f"Thiếu party key cho file #{fi}")
        keys[str(fi)] = party.to_dict()
    return {"per_file": True, "files": keys, "file_indices": targets}
