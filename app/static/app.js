let selectedProfileId = null;
let selectedProfileEllMax = 20;
let selectedEncryptMode = "bte";
let userBeEllMax = 32;
let userProfilesCache = [];
let userBtePendingCache = [];
let validatorProfileSharesCache = [];
let validatorProjectsCache = [];
let selectedValidatorProfileId = null;
let adminProfilesCache = [];
let encryptedDone = false;
let uploadedPackageFile = null;
let uploadedPackageMeta = null;
let adminUsersCache = [];
/** @type {Map<number, { party_id: number, files: Array<{file_index: number, filename: string, share: string}> }>} */
const validatorPreparedShares = new Map();

let authToken = localStorage.getItem("auth_token");
let currentUser = null;

if (!authToken) {
  window.location.replace("/login");
}

const $ = (id) => document.getElementById(id);

function setAuthMsg(msg, ok = true) {
  const el = $("auth-msg");
  if (!el) return;
  el.textContent = msg || "";
  el.className = `auth-msg ${msg ? (ok ? "ok" : "err") : ""}`;
}

function formatApiError(detail, fallback = "Có lỗi xảy ra") {
  if (!detail) return fallback;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const labels = {
      username: "Username",
      email: "Email",
      password: "Mật khẩu",
      party_id: "Party",
      user_id: "Validator",
      session_id: "Session",
      request_id: "Project",
      validator_username: "Validator",
    };
    const vi = {
      "String should have a valid integer": "phải là số nguyên",
      "Input should be a valid integer": "phải chọn giá trị hợp lệ",
      "String should have at least 6 characters": "tối thiểu 6 ký tự",
      "String should have at least 3 characters": "tối thiểu 3 ký tự",
      "value is not a valid email address": "email không hợp lệ",
    };
    return detail
      .map((e) => {
        const field = e.loc?.slice(-1)[0];
        const name = labels[field] || field || "Dữ liệu";
        const msg = vi[e.msg] || e.msg;
        return `${name}: ${msg}`;
      })
      .join(" · ");
  }
  if (typeof detail === "object") {
    try {
      return detail.message || detail.error || JSON.stringify(detail);
    } catch {
      return fallback;
    }
  }
  return fallback;
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function errorMessage(err, fallback = "Có lỗi xảy ra") {
  if (!err) return fallback;
  if (typeof err === "string") return err;
  if (err.message) return err.message;
  try {
    return JSON.stringify(err);
  } catch {
    return fallback;
  }
}

async function parseApiResponse(res) {
  let data = {};
  try {
    data = await res.json();
  } catch {
    /* ignore */
  }
  if (!res.ok) throw new Error(formatApiError(data.detail, `Lỗi ${res.status}`));
  return data;
}

async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  return fetch(url, { ...options, headers });
}

async function authDownload(url, filename) {
  const res = await apiFetch(url);
  let detail = "";
  if (!res.ok) {
    try {
      const err = await res.json();
      detail = formatApiError(err.detail, "Tải file thất bại");
    } catch {
      /* ignore */
    }
    throw new Error(detail || "Tải file thất bại");
  }
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function downloadBtnHtml(url, label, filename) {
  const id = `dl-${Math.random().toString(36).slice(2, 9)}`;
  setTimeout(() => {
    const btn = document.getElementById(id);
    if (!btn) return;
    btn.addEventListener("click", async (e) => {
      e.preventDefault();
      try {
        await authDownload(url, filename);
      } catch (err) {
        alert(err.message);
      }
    });
  }, 0);
  return `<button type="button" class="btn link-dl" id="${id}">${label}</button>`;
}

function saveAuth(token, user) {
  authToken = token;
  currentUser = user;
  localStorage.setItem("auth_token", token);
  localStorage.setItem("auth_user", JSON.stringify(user));
  renderAuthUI();
}

function clearAuth() {
  authToken = null;
  currentUser = null;
  localStorage.removeItem("auth_token");
  localStorage.removeItem("auth_user");
  renderAuthUI();
}

function renderAuthUI() {
  if (!authToken || !currentUser) {
    window.location.replace("/login");
    return;
  }
  $("auth-username-display").textContent = currentUser.username;
  const badge = $("auth-role-badge");
  const roleLabel = (currentUser.role || "user").toUpperCase();
  badge.textContent = roleLabel;
  badge.className = `auth-role role-${currentUser.role}`;
  document.title = `${currentUser.username} (${roleLabel}) — Batch Encryption`;
  applyRoleUI();
  loadRequests();
  if (currentUser.role === "user") loadUserEncryptOptions();
  if (currentUser.role === "admin") {
    loadAdminPanel();
    loadAdminProfiles();
  }
  if (currentUser.role === "validator") loadValidatorWorkspace();
  if (currentUser.role === "admin") loadAuditLogs();
  connectNotifications();
}

const ROLE_BANNERS = {
  admin: "👑 Admin Console — Thiết lập BTE Profile, quản lý user, xử lý yêu cầu.",
  validator: "🔑 Validator — Quản lý mảnh BTE và phê duyệt project từ User.",
  user: "📁 User Portal — Chọn lô → mã hóa file → gửi yêu cầu → tải ZIP.",
};

function applyRoleUI() {
  const role = currentUser?.role || "user";
  document.body.className = `role-${role}`;

  const dashAdmin = $("dashboard-admin");
  const dashValidator = $("dashboard-validator");
  const dashUser = $("dashboard-user");

  dashAdmin && (dashAdmin.hidden = role !== "admin");
  dashValidator && (dashValidator.hidden = role !== "validator");
  dashUser && (dashUser.hidden = role !== "user");

  const banner = $("role-banner");
  if (banner) banner.textContent = ROLE_BANNERS[role] || "";

  if (role === "validator" && currentUser.party_id) {
    const el = $("validator-party-label");
    if (el) el.textContent = String(currentUser.party_id);
  }
}

async function loadUserEncryptOptions() {
  const select = $("user-profile-id");
  const hintEl = $("user-encrypt-mode-hint");
  const encBtn = $("btn-encrypt");
  const modeEl = $("user-encrypt-mode");
  if (!modeEl) return;

  if (select) {
    select.innerHTML = `<option value="">— Đang tải…</option>`;
    select.disabled = true;
  }

  const savedMode = localStorage.getItem("user_encrypt_mode");
  if (savedMode === "be" || savedMode === "bte") {
    modeEl.value = savedMode;
    selectedEncryptMode = savedMode;
  }

  try {
    let data;
    const res = await apiFetch("/api/crypto/options");
    if (res.ok) {
      data = await parseApiResponse(res);
    } else if (res.status === 404) {
      const legacy = await parseApiResponse(await apiFetch("/api/crypto/profiles"));
      data = { be: { ell_max: 32 }, bte_profiles: legacy.profiles || [], bte_pending: [] };
    } else {
      data = await parseApiResponse(res);
    }

    userBeEllMax = data.be?.ell_max || 32;
    userProfilesCache = data.bte_profiles || [];
    userBtePendingCache = data.bte_pending || [];
    updateUserProfileSelect();
    onUserEncryptModeChange();
  } catch (e) {
    if (select) {
      select.disabled = false;
      select.innerHTML = `<option value="">— Không tải được danh sách —</option>`;
    }
    if (hintEl) {
      hintEl.innerHTML =
        `<span class="err">Không tải được cấu hình mã hóa: ${escapeHtml(e.message)}. ` +
        `Thử F5 hoặc chọn chế độ <strong>BE</strong> để mã hóa ngay.</span>`;
    }
    if (encBtn) encBtn.disabled = selectedEncryptMode !== "be";
  }
}

function updateUserProfileSelect() {
  const select = $("user-profile-id");
  if (!select) return;
  select.disabled = false;

  if (userProfilesCache.length) {
    const saved = localStorage.getItem("user_profile_id");
    select.innerHTML = userProfilesCache
      .map(
        (p) =>
          `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label || p.id)} · N=${p.n} t=${p.t} · tối đa ${p.ell_max} file</option>`
      )
      .join("");
    if (saved && userProfilesCache.some((p) => p.id === saved)) {
      select.value = saved;
    } else if (userProfilesCache.length === 1) {
      select.value = userProfilesCache[0].id;
    }
    return;
  }

  if (userBtePendingCache.length) {
    const names = userBtePendingCache
      .map((p) => `${escapeHtml(p.label || p.id)} (${p.shares_assigned || 0}/${p.n} mảnh)`)
      .join(", ");
    select.innerHTML = `<option value="">— Profile chưa sẵn sàng —</option>`;
    const hintEl = $("user-encrypt-mode-hint");
    if (hintEl && selectedEncryptMode === "bte") {
      hintEl.innerHTML =
        `<span class="err">Có ${userBtePendingCache.length} BTE profile đang thiết lập (${names}). ` +
        `Admin cần cấp đủ mảnh validator và bấm <strong>Xóa MSK</strong>. ` +
        `Hoặc chọn chế độ <strong>BE</strong> để mã hóa ngay.</span>`;
    }
    return;
  }

  select.innerHTML = `<option value="">— Chưa có BTE profile —</option>`;
}

function onUserEncryptModeChange() {
  const modeEl = $("user-encrypt-mode");
  const bteWrap = $("user-bte-profile-wrap");
  const hintEl = $("user-encrypt-mode-hint");
  const filesHint = $("encrypt-files-hint");
  const encBtn = $("btn-encrypt");
  const select = $("user-profile-id");
  if (!modeEl) return;

  selectedEncryptMode = modeEl.value === "be" ? "be" : "bte";
  localStorage.setItem("user_encrypt_mode", selectedEncryptMode);

  if (bteWrap) bteWrap.classList.toggle("hidden", selectedEncryptMode !== "bte");

  if (selectedEncryptMode === "be") {
    selectedProfileId = null;
    selectedProfileEllMax = userBeEllMax;
    if (hintEl) {
      hintEl.textContent =
        "BE — mã hóa trực tiếp, không cần profile. Khi giải mã, Admin xử lý sbk.";
    }
    if (filesHint) filesHint.textContent = `Chọn 1 đến ${userBeEllMax} file trong lô`;
    if (encBtn) encBtn.disabled = false;
    updateUserWizard(1);
  } else {
    const pid = select?.value || "";
    const profile = userProfilesCache.find((p) => p.id === pid);
    selectedProfileId = profile?.id || null;
    selectedProfileEllMax = profile?.ell_max || 20;
    if (!userProfilesCache.length) {
      if (hintEl && !userBtePendingCache.length) {
        hintEl.innerHTML =
          `<span class="err">Chưa có BTE profile — liên hệ Admin thiết lập trong tab BTE Profile. ` +
          `Hoặc chọn chế độ <strong>BE</strong>.</span>`;
      }
      if (encBtn) encBtn.disabled = true;
    } else if (profile) {
      localStorage.setItem("user_profile_id", profile.id);
      if (hintEl) {
        hintEl.innerHTML =
          `BTE · profile <code>${escapeHtml(profile.id)}</code> · Validator phê duyệt khi giải mã`;
      }
      if (filesHint) filesHint.textContent = `Chọn 1 đến ${profile.ell_max} file trong lô`;
      if (encBtn) encBtn.disabled = false;
      updateUserWizard(1);
    } else {
      if (hintEl) hintEl.textContent = "Chọn BTE profile để tiếp tục.";
      if (encBtn) encBtn.disabled = true;
    }
  }
  renderSelectedFiles();
}

function onUserProfileChange() {
  if (selectedEncryptMode !== "bte") return;
  onUserEncryptModeChange();
}

function activeRequestsContainer() {
  const role = currentUser?.role;
  if (role === "admin") return $("requests-list") || document.querySelector("#dashboard-admin .requests-slot");
  if (role === "validator") return $("validator-projects-list");
  if (role === "user") return document.querySelector("#dashboard-user .requests-slot");
  return null;
}

async function refreshMe() {
  if (!authToken) {
    window.location.href = "/login";
    return;
  }
  const res = await apiFetch("/api/auth/me");
  if (!res.ok) {
    clearAuth();
    window.location.href = "/login";
    return;
  }
  currentUser = await res.json();
  localStorage.setItem("auth_user", JSON.stringify(currentUser));
  renderAuthUI();
}

$("btn-logout")?.addEventListener("click", (e) => {
  window.logoutAndGoLogin(e);
});


function showResult(el, msg, ok = true) {
  el.innerHTML = msg;
  el.className = `result show ${ok ? "ok" : "err"}`;
}

function parseEll() {
  if (currentUser?.role === "user") {
    if (selectedEncryptMode === "be") return userBeEllMax;
    return selectedProfileEllMax || 20;
  }
  const el = $("ell");
  const fromInput = el ? parseInt(el.value, 10) : NaN;
  return Number.isFinite(fromInput) ? fromInput : 20;
}

function isBteMode() {
  const modeEl = $("mode");
  return setupMode === "bte" || (modeEl?.value === "bte" && !setupMode);
}

function updateFlowPanels() {
  if (!$("be-predec-panel")) return;
  const bte = isBteMode();
  $("be-predec-panel")?.classList.toggle("hidden", bte);
  $("bte-predec-panel")?.classList.toggle("hidden", !bte);
  $("be-decrypt-panel")?.classList.toggle("hidden", bte);
  $("bte-decrypt-panel")?.classList.toggle("hidden", !bte);
}

function updateFilesHint() {
  const hint = $("encrypt-hint");
  if (!hint) return;
  const ell = parseEll();
  const modeLabel = isBteMode() ? "BTE" : "BE";
  hint.innerHTML =
    `Chọn <strong>1 đến ${ell} file</strong> (tối đa theo ℓ session). Mỗi file: AES-GCM + ${modeLabel}.`;
}

function getEncryptResultEl() {
  return $("encrypt-result");
}

function getDecryptRequestResultEl() {
  return $("decrypt-request-result");
}

function resetPackageUpload() {
  uploadedPackageFile = null;
  uploadedPackageMeta = null;
  const status = $("package-upload-status");
  if (status) status.textContent = "";
  const picker = $("package-file-picker");
  const list = $("package-file-list");
  if (picker) picker.classList.add("hidden");
  if (list) list.innerHTML = "";
  const crBtn = $("btn-create-request");
  if (crBtn) crBtn.disabled = true;
}

function renderPackageFilePicker(data) {
  const picker = $("package-file-picker");
  const list = $("package-file-list");
  if (!picker || !list || !data?.files?.length) return;
  picker.classList.remove("hidden");
  list.innerHTML = data.files
    .map((f, i) => {
      const idx = f.index != null ? f.index : i + 1;
      const name = escapeHtml(f.filename || `file-${idx}`);
      return (
        `<label class="package-file-option">` +
        `<input type="checkbox" name="pkg-file-pick" value="${idx}" checked />` +
        `<span><strong>#${idx}</strong> ${name}</span>` +
        `</label>`
      );
    })
    .join("");
}

function getSelectedPackageFileIndices() {
  const boxes = document.querySelectorAll('input[name="pkg-file-pick"]:checked');
  const out = Array.from(boxes)
    .map((el) => parseInt(el.value, 10))
    .filter((n) => Number.isFinite(n));
  return out;
}

function formatSelectedFilesLabel(r) {
  const files = r.package_files || [];
  const selected = r.selected_files || [];
  if (!selected.length || selected.length === files.length) {
    return files.length ? `${files.length} file` : "";
  }
  const names = selected
    .map((idx) => {
      const f = files.find((x) => x.index === idx);
      return f ? `#${idx} ${f.filename}` : `#${idx}`;
    })
    .join(", ");
  return `Giải mã: ${names}`;
}

function getFileInput() {
  return $("files");
}

function getFilesSelectedEl() {
  return $("files-selected");
}

function renderSelectedFiles() {
  const input = getFileInput();
  const files = input?.files;
  const ell = parseEll();
  const el = getFilesSelectedEl();
  if (!el) return;
  if (!files.length) {
    el.textContent = "";
    return;
  }
  const names = Array.from(files, (f) => f.name).join(", ");
  const over = files.length > ell;
  el.innerHTML = over
    ? `⚠ Đã chọn <strong>${files.length}</strong> file (vượt ℓ=${ell}): ${names}`
    : `✓ Đã chọn <strong>${files.length}</strong>/${ell} file: ${names}`;
  el.style.color = over ? "#f87171" : "var(--accent2)";
}

function renderBtePartyPick() {
  const box = $("bte-party-pick");
  box.innerHTML = "";
  if (!bteShares.length) return;

  for (const s of bteShares) {
    const label = document.createElement("label");
    label.className = "party-item ok";
    label.innerHTML =
      `<input type="checkbox" name="bte-pick" value="${s.party_id}" />` +
      `<div><strong>Party ${s.party_id}</strong><div class="party-meta">${s.share.slice(0, 48)}…</div></div>`;
    box.appendChild(label);
  }
  $("btn-bte-decrypt").disabled = false;
}

function renderBtePartyPickFromSecret(secretText) {
  try {
    const data = JSON.parse(secretText);
    const parties = data.parties || [];
    if (!parties.length) return false;
    const box = $("bte-party-pick");
    box.innerHTML = "";
    for (const p of parties) {
      const label = document.createElement("label");
      label.className = "party-item ok";
      label.innerHTML =
        `<input type="checkbox" name="bte-pick" value="${p.party_id}" />` +
        `<div><strong>Party ${p.party_id}</strong></div>`;
      box.appendChild(label);
    }
    $("btn-bte-decrypt").disabled = false;
    updateBteDecryptModeHint("secret");
    return true;
  } catch {
    return false;
  }
}

function isBteSecretJson(text) {
  const s = text.trim();
  return s.startsWith("{") && s.includes('"parties"');
}

function parseManualShareLines(text) {
  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
  if (!lines.length || isBteSecretJson(text)) return null;
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const colon = line.match(/^(\d+)\s*[:=]\s*(\S+)$/);
    if (colon) {
      out.push({ party_id: parseInt(colon[1], 10), share: colon[2] });
    } else {
      out.push({ party_id: i + 1, share: line });
    }
  }
  return out.length ? out : null;
}

function updateBteDecryptModeHint(mode, shareCount = 0) {
  const el = $("bte-decrypt-mode-hint");
  if (!el) return;
  const tNeed = setupT || parseInt($("t").value, 10) || 3;
  if (mode === "shares") {
    const short =
      shareCount > 0 && shareCount < tNeed
        ? ` (hiện <strong>${shareCount}</strong> — cần t=${tNeed} để giải mã)`
        : "";
    el.innerHTML =
      `Đang dùng <strong>share thủ công</strong>${short}. ` +
      `Hoặc <strong>xóa ô share</strong> và tick party bên dưới.`;
  } else if (mode === "secret") {
    el.innerHTML = `Đang dùng <strong>secret_key.json</strong> — tick party bên dưới (cần t=${tNeed} để giải mã).`;
  } else if (bteShares.length) {
    el.innerHTML =
      `Tick party bên dưới <em>hoặc</em> dán share thủ công vào ô trên (mỗi dòng <code>party_id:share</code>).`;
  } else {
    el.textContent = "";
  }
}

function openShareModal(partyId, share) {
  $("share-modal-party").textContent = partyId;
  $("share-modal-full").value = `${partyId}:${share}`;
  $("share-modal").classList.remove("hidden");
}

function initShareModal() {
  $("share-modal-close")?.addEventListener("click", () => $("share-modal")?.classList.add("hidden"));
  $("share-modal-backdrop")?.addEventListener("click", () => $("share-modal")?.classList.add("hidden"));
  $("share-modal-copy")?.addEventListener("click", async () => {
    const text = $("share-modal-full").value;
    try {
      await navigator.clipboard.writeText(text);
      const btn = $("share-modal-copy");
      btn.textContent = "Đã copy!";
      setTimeout(() => {
        btn.textContent = "Copy";
      }, 1500);
    } catch {
      $("share-modal-full").select();
      document.execCommand("copy");
    }
  });
}

function showBteSharesResult(data) {
  bteShares = data.shares || [];
  setupT = data.t ?? setupT;
  setupN = data.n ?? setupN;
  const list = $("bte-shares-list");
  list.innerHTML = "";
  for (const s of bteShares) {
    const div = document.createElement("div");
    div.className = "party-item ok party-item-view";
    div.innerHTML =
      `<div><strong>Party ${s.party_id}</strong> — share OK</div>` +
      `<div class="party-meta">${s.share.slice(0, 64)}…</div>` +
      `<div class="party-view-hint">Bấm để xem full share &amp; copy</div>`;
    div.addEventListener("click", () => openShareModal(s.party_id, s.share));
    list.appendChild(div);
  }
  renderBtePartyPick();
  updateBteDecryptModeHint("session");
  showResult(
    $("predec-result"),
    `✓ <strong>${data.count}</strong> party đã tạo share.<br>` +
      `Bấm từng party để xem/copy share (<code>party_id:share</code>).<br>` +
      `Bước 4: tick ≥ <strong>t=${data.t}</strong> party <em>hoặc</em> dán share thủ công (mỗi dòng 1 party).<br>` +
      `<span class="hint">Thử chọn chỉ 2 party → sẽ lỗi (đúng thiết kế threshold).</span>`
  );
}

function copyText(text) {
  navigator.clipboard?.writeText(text).catch(() => {});
}

function updateUserWizard(step) {
  for (let i = 1; i <= 4; i++) {
    const el = $(`wiz-${i}`);
    if (!el) continue;
    el.classList.toggle("active", i === step);
    el.classList.toggle("done", i < step);
  }
}

$("mode")?.addEventListener("change", () => {
  const isBte = $("mode").value === "bte";
  document.querySelectorAll(".bte-only").forEach((el) => {
    el.classList.toggle("hidden", !isBte);
  });
});

$("ell")?.addEventListener("input", () => {});
$("files")?.addEventListener("change", renderSelectedFiles);

$("user-encrypt-mode")?.addEventListener("change", onUserEncryptModeChange);
$("user-profile-id")?.addEventListener("change", onUserProfileChange);

async function runEncrypt(clickedBtn) {
  const resultEl = getEncryptResultEl();
  if (selectedEncryptMode === "bte" && !selectedProfileId) {
    showResult(resultEl, "Chọn BTE profile hoặc chuyển sang chế độ BE", false);
    return;
  }
  const input = getFileInput();
  const files = input?.files;
  const ell = parseEll();
  if (!files?.length) {
    showResult(resultEl, "Chọn ít nhất 1 file", false);
    return;
  }
  if (files.length > ell) {
    showResult(resultEl, `Chỉ được tối đa ${ell} file mỗi lô.`, false);
    return;
  }

  const fd = new FormData();
  fd.append("mode", selectedEncryptMode);
  if (selectedEncryptMode === "bte") fd.append("profile_id", selectedProfileId);
  for (const f of files) fd.append("files", f);

  const btn = clickedBtn;
  const prev = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Đang mã hóa…";

  try {
    const res = await apiFetch("/api/encrypt", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Encrypt failed");

    encryptedDone = true;
    updateUserWizard(2);

    const modeLabel = (data.mode || selectedEncryptMode).toUpperCase();
    const pkgName = data.package_id || selectedProfileId || modeLabel;
    showResult(
      resultEl,
      `✓ Đã mã hóa <strong>${data.files_encrypted}</strong> file (${modeLabel}, lô ${files.length} file).` +
        `<br>` +
        downloadBtnHtml(
          data.download_url || `/api/download/package/${encodeURIComponent(pkgName)}`,
          "⬇ Tải gói mã hóa",
          `encrypted_${pkgName}.json`
        ) +
        `<br><span class="hint">Lưu file này. Khi cần file gốc, sang <strong>② Yêu cầu giải mã</strong> — upload lại gói vừa tải.</span>`
    );
  } catch (e) {
    showResult(resultEl, `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.textContent = prev;
  }
}

$("btn-encrypt")?.addEventListener("click", () => runEncrypt($("btn-encrypt")));

$("encrypted-package-file")?.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  const statusEl = $("package-upload-status");
  resetPackageUpload();
  if (!file) return;
  try {
    const text = await file.text();
    const data = JSON.parse(text);
    if (!data.mode || !Array.isArray(data.files) || !data.files.length) {
      throw new Error("Không phải gói mã hóa hợp lệ");
    }
    uploadedPackageFile = file;
    uploadedPackageMeta = data;
    if (statusEl) {
      const model = data.encryption_model === "per_file" ? " · từng file độc lập" : "";
      const profileHint = data.profile_id ? ` · profile <code>${data.profile_id}</code>` : "";
      statusEl.innerHTML =
        `✓ <strong>${data.mode.toUpperCase()}</strong> · ${data.files.length} file trong lô${model}${profileHint}`;
    }
    renderPackageFilePicker(data);
    const crBtn = $("btn-create-request");
    if (crBtn) crBtn.disabled = false;
  } catch (err) {
    uploadedPackageFile = null;
    if (statusEl) statusEl.innerHTML = `<span class="err">✗ ${err.message}</span>`;
  }
});

$("btn-create-request")?.addEventListener("click", async () => {
  if (!uploadedPackageFile) {
    showResult(getDecryptRequestResultEl(), "Upload gói mã hóa trước", false);
    return;
  }
  const picked = getSelectedPackageFileIndices();
  if (!picked.length) {
    showResult(getDecryptRequestResultEl(), "Chọn ít nhất một file cần giải mã", false);
    return;
  }
  const btn = $("btn-create-request");
  const prev = btn?.textContent;
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Đang gửi…";
  }
  try {
    const fd = new FormData();
    fd.append("encrypted_package", uploadedPackageFile);
    fd.append("selected_files", JSON.stringify(picked));
    const res = await apiFetch("/api/requests/submit", { method: "POST", body: fd });
    const data = await parseApiResponse(res);
    const st = data.request?.status;
    const codeStr = data.request?.request_code || "";
    updateUserWizard(st === "completed" ? 4 : 3);
    const msg =
      st === "completed"
        ? `✓ Yêu cầu <strong>${codeStr}</strong> đã được xử lý — tải file gốc trong <strong>Yêu cầu của tôi</strong>.`
        : `✓ Đã gửi yêu cầu <strong>${codeStr}</strong> — chờ Admin/Validator phê duyệt.`;
    showResult(getDecryptRequestResultEl(), msg);
    loadRequests();
  } catch (e) {
    showResult(getDecryptRequestResultEl(), `✗ ${e.message}`, false);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = prev || "Gửi yêu cầu giải mã";
    }
  }
});

document.querySelectorAll(".btn-refresh-req").forEach((btn) => {
  btn.addEventListener("click", () => loadRequests());
});
$("btn-refresh-requests")?.addEventListener("click", () => loadRequests());

$("btn-purge-requests")?.addEventListener("click", async () => {
  if (!window.confirm("Xóa toàn bộ yêu cầu giải mã? Hành động không hoàn tác.")) return;
  try {
    const data = await parseApiResponse(
      await apiFetch("/api/requests/purge-all", { method: "DELETE" })
    );
    alert(`Đã xóa ${data.deleted} yêu cầu.`);
    loadRequests();
  } catch (e) {
    alert(e.message);
  }
});

async function provisionValidatorKey(userId, username) {
  if (!confirm(`Cấp validation key cho ${username}?`)) return;
  try {
    const data = await parseApiResponse(
      await apiFetch(`/api/admin/validators/${userId}/validation-key`, { method: "POST" })
    );
    alert(`Đã cấp validation key cho ${data.username || username}.`);
    loadAdminPanel();
  } catch (e) {
    alert(e.message);
  }
}

async function revokeValidatorKey(userId, username) {
  if (!confirm(`Thu hồi validation key của ${username}? Validator sẽ không phê duyệt được cho đến khi được cấp lại.`)) return;
  try {
    await parseApiResponse(
      await apiFetch(`/api/admin/validators/${userId}/validation-key`, { method: "DELETE" })
    );
    alert(`Đã thu hồi validation key của ${username}.`);
    loadAdminPanel();
  } catch (e) {
    alert(e.message);
  }
}

async function loadValidatorWorkspace() {
  if (currentUser?.role !== "validator") return;
  await loadValidatorProfileShares();
  if (selectedValidatorProfileId) {
    await loadValidatorProjects(selectedValidatorProfileId);
  } else {
    renderValidatorProjects([]);
    renderValidatorShardDetail(null);
  }
}

async function loadValidatorProfileShares() {
  if (currentUser?.role !== "validator") return;
  try {
    const data = await parseApiResponse(await apiFetch("/api/keys/profile-shares"));
    const prev = selectedValidatorProfileId;
    validatorProfileSharesCache = data.profile_shares || [];
    if (!validatorProfileSharesCache.some((s) => s.profile_id === prev)) {
      selectedValidatorProfileId = validatorProfileSharesCache[0]?.profile_id ?? null;
    }
    renderValidatorProfileShares(validatorProfileSharesCache);
    renderValidatorShardDetail(getSelectedValidatorProfileShare());
    updateValidatorStats();
  } catch {
    validatorProfileSharesCache = [];
    selectedValidatorProfileId = null;
    renderValidatorProfileShares([]);
    renderValidatorShardDetail(null);
  }
}

async function loadValidatorProjects(profileId) {
  if (!profileId || currentUser?.role !== "validator") return;
  try {
    const data = await parseApiResponse(
      await apiFetch(`/api/keys/profile-shares/${encodeURIComponent(profileId)}/projects`)
    );
    validatorProjectsCache = data.projects || [];
    const title = $("validator-projects-title");
    const hint = $("validator-projects-hint");
    const label = data.label || profileId;
    if (title) title.textContent = `Project · ${label}`;
    if (hint) {
      hint.textContent = `Party ${data.party_id} · profile ${profileId} · ${validatorProjectsCache.length} yêu cầu`;
    }
    renderValidatorProjects(validatorProjectsCache);
    updateValidatorStats();
  } catch (e) {
    validatorProjectsCache = [];
    renderValidatorProjects([]);
    const title = $("validator-projects-title");
    const hint = $("validator-projects-hint");
    if (title) title.textContent = "Project yêu cầu giải mã";
    if (hint) hint.innerHTML = `<span class="err">${escapeHtml(e.message)}</span>`;
  }
}

function getSelectedValidatorProfileShare() {
  return (
    validatorProfileSharesCache.find((s) => s.profile_id === selectedValidatorProfileId) || null
  );
}

function selectValidatorProfile(profileId) {
  selectedValidatorProfileId = profileId;
  renderValidatorProfileShares(validatorProfileSharesCache);
  renderValidatorShardDetail(getSelectedValidatorProfileShare());
  loadValidatorProjects(profileId);
}

function updateValidatorStats() {
  if (currentUser?.role !== "validator") return;
  let pending = 0;
  let done = 0;
  for (const s of validatorProfileSharesCache) {
    const st = s.project_stats || {};
    pending += st.pending || 0;
    done += st.approved_by_me || 0;
  }
  const pEl = $("stat-validator-pending");
  const dEl = $("stat-validator-done");
  if (pEl) pEl.textContent = String(pending);
  if (dEl) dEl.textContent = String(done);
}

function renderValidatorProfileShares(shares) {
  const box = $("validator-profile-shares-list");
  if (!box) return;
  if (!shares.length) {
    box.innerHTML =
      `<p class="hint">Chưa có mảnh BTE nào — nhờ Admin cấp mảnh cố định trong tab <strong>BTE Profile</strong>.</p>`;
    return;
  }
  box.innerHTML = shares
    .map((s) => {
      const st = s.project_stats || {};
      const selected = selectedValidatorProfileId === s.profile_id ? " selected" : "";
      const pending = st.pending || 0;
      const pill =
        pending > 0
          ? `<span class="validator-share-status-pill warn">${pending} chờ</span>`
          : `<span class="validator-share-status-pill ok">Party ${s.party_id}</span>`;
      return (
        `<div class="validator-share-item${selected}" data-profile-id="${escapeHtml(s.profile_id)}" role="button" tabindex="0">` +
        `<div class="validator-share-main">` +
        `<strong>${escapeHtml(s.label || s.profile_id)}</strong>` +
        `<div class="validator-share-meta">Party ${s.party_id} · N=${s.n} t=${s.t} · ${st.total || 0} project</div>` +
        `</div>${pill}</div>`
      );
    })
    .join("");

  box.querySelectorAll("[data-profile-id]").forEach((el) => {
    const pick = () => selectValidatorProfile(el.dataset.profileId);
    el.addEventListener("click", pick);
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        pick();
      }
    });
  });
}

function renderValidatorShardDetail(share) {
  const box = $("validator-shard-detail");
  if (!box) return;
  if (!share) {
    box.innerHTML = `<p class="hint">Chọn một mảnh ở trên để quản lý project yêu cầu giải mã.</p>`;
    return;
  }
  const st = share.project_stats || {};
  const partyEl = $("validator-party-label");
  if (partyEl) partyEl.textContent = String(share.party_id);
  box.innerHTML =
    `<p class="step-label">Mảnh BTE cố định</p>` +
    `<h3 style="margin:0.25rem 0 0.75rem">${escapeHtml(share.label || share.profile_id)}</h3>` +
    `<p><strong>Profile:</strong> <code>${escapeHtml(share.profile_id)}</code></p>` +
    `<p><strong>Party:</strong> ${share.party_id} · <strong>Ngưỡng:</strong> t=${share.t} / N=${share.n}</p>` +
    `<p><strong>Project:</strong> ${st.total || 0} tổng · ${st.pending || 0} chờ phê duyệt · ${st.approved_by_me || 0} bạn đã duyệt</p>` +
    `<p class="hint">Cấp lúc: ${formatShortTime(share.created_at)} · Mảnh được mã hóa bằng validation key của bạn</p>`;
}

function validatorAlreadySentShare(r) {
  return (
    r.approved_by_me ||
    (r.shares || []).some((s) => s.validator_id === currentUser?.id)
  );
}

function validatorBteShareActionsHtml(r, profileId = "") {
  const rid = r.request_id ?? r.id;
  const prep = validatorPreparedShares.get(rid);
  const hasPrep = Boolean(prep?.files?.length);
  const canAct = r.can_approve !== false && !validatorAlreadySentShare(r);
  const pool = r.share_pool;
  const primaryFull =
    pool && (pool.primary_validators ?? 0) >= (r.t_required ?? pool.primary_validators ?? 0);
  if (!canAct) {
    if (validatorAlreadySentShare(r)) {
      const tier = (r.shares || []).find((s) => s.validator_id === currentUser?.id)?.pool_tier;
      if (tier === "spare") {
        return `<span class="hint ok">✓ Đã gửi khóa (dự phòng)</span> `;
      }
      return `<span class="hint ok">✓ Đã gửi khóa (chính)</span> `;
    }
    return "";
  }
  const pid = profileId || r.profile_id || selectedValidatorProfileId || "";
  const fileHint = hasPrep
    ? prep.files.map((f) => `#${f.file_index} ${escapeHtml(f.filename || "")}`).join(", ")
    : "";
  const spareHint = primaryFull
    ? `<span class="hint warn">Đủ ${r.t_required} validator chính — gửi sẽ vào hàng dự phòng</span> `
    : "";
  return (
    spareHint +
    `<button type="button" class="btn sm" data-act="prepare-share" data-id="${rid}" data-profile="${escapeHtml(pid)}">Tạo khóa</button> ` +
    `<button type="button" class="btn sm primary" data-act="submit-share" data-id="${rid}" data-profile="${escapeHtml(pid)}"` +
    (hasPrep ? "" : " disabled") +
    `>${primaryFull ? "Gửi (dự phòng)" : "Gửi khóa"}</button> ` +
    (hasPrep
      ? `<span class="hint ok">✓ Đã tạo khóa (${escapeHtml(fileHint)})</span> `
      : `<span class="hint">Tạo khóa PreDec cho batch này trước khi gửi</span> `)
  );
}

function renderValidatorProjects(projects) {
  const box = $("validator-projects-list");
  if (!box) return;
  if (!selectedValidatorProfileId) {
    box.innerHTML = `<p class="hint">Chọn mảnh BTE ở trên để xem project.</p>`;
    return;
  }
  if (!projects.length) {
    box.innerHTML = `<p class="hint">Chưa có yêu cầu giải mã nào cho profile này.</p>`;
    return;
  }
  box.innerHTML = projects
    .map((p) => {
      const prog = p.n_parties != null ? bteApprovalLabel(p) : "";
      let actions = "";
      if (p.can_approve) {
        actions += validatorBteShareActionsHtml(p, selectedValidatorProfileId);
      } else if (p.approved_by_me) {
        actions += `<span class="hint ok">✓ Đã gửi khóa</span> `;
      }
      if (p.status === "completed") {
        actions += `<span class="hint ok">Hoàn tất</span> `;
      } else if (["cancelled", "rejected"].includes(p.status)) {
        actions += `<span class="hint">${statusLabel(p.status)}</span> `;
      } else if (!p.can_approve && !p.approved_by_me) {
        actions += `<button type="button" class="btn sm warn" data-act="reject-req" data-id="${p.request_id}">Từ chối</button> `;
      }
      actions +=
        `<button type="button" class="btn sm danger ghost" data-act="delete-req" data-id="${p.request_id}" ` +
        `data-req-code="${escapeHtml(p.request_code)}">Xóa</button>`;
      const owner = p.owner_username ? ` · ${escapeHtml(p.owner_username)}` : "";
      return (
        `<div class="request-item approval-card">` +
        `<div class="request-head"><strong>${escapeHtml(p.request_code)}</strong> ` +
        `<span class="request-status">${statusLabel(p.status)}</span></div>` +
        `<div class="request-meta">${prog}${owner} · ${formatShortTime(p.created_at)}</div>` +
        (p.note ? `<div class="request-meta hint">${escapeHtml(p.note)}</div>` : "") +
        `<div class="request-actions">${actions}</div></div>`
      );
    })
    .join("");

  box.querySelectorAll("[data-act]").forEach((btn) => {
    btn.addEventListener("click", () =>
      handleRequestAction(
        btn.dataset.act,
        parseInt(btn.dataset.id, 10),
        "",
        btn.dataset.reqCode || "",
        btn.dataset.profile || selectedValidatorProfileId || ""
      )
    );
  });
}

function validatorCanApproveRequest(r) {
  if (r.profile_id) {
    return validatorProfileSharesCache.some((s) => s.profile_id === r.profile_id);
  }
  return validatorProfileSharesCache.some((s) => s.profile_id === r.session_id);
}

async function loadRequests() {
  const box = activeRequestsContainer();
  if (!box) return;
  try {
    if (currentUser?.role === "validator") {
      await loadValidatorWorkspace();
      return;
    }
    const res = await apiFetch(`/api/requests?_=${Date.now()}`);
    const data = await parseApiResponse(res);
    const requests = data.requests || [];
    renderRequests(requests, box);
    if (currentUser?.role === "admin") {
      const pending = requests.filter((r) => r.status === "pending" || r.status === "partial").length;
      const pEl = $("stat-pending-req");
      if (pEl) pEl.textContent = String(pending);
    }
  } catch (e) {
    box.innerHTML = `<p class="hint err">${e.message}</p>`;
  }
}

function formatShortTime(iso) {
  if (!iso) return "—";
  try {
    const d = new Date(iso);
    return d.toLocaleString("vi-VN", { dateStyle: "short", timeStyle: "short" });
  } catch {
    return iso.slice(0, 16);
  }
}

function sessionOptionLabel(s) {
  const reqPart = s.open_requests?.length
    ? `${s.open_requests.join(", ")} · `
    : "";
  const pkg = s.has_package ? "có gói" : "chưa có gói";
  const shortId = s.session_id ? `${s.session_id.slice(0, 8)}…` : "?";
  return `${reqPart}${shortId} · N=${s.n} t=${s.t} · ${pkg}`;
}

function renderBteAssignContext(item) {
  const box = $("bte-assign-context");
  if (!box) return;
  if (!item) {
    box.innerHTML = `<p>Chưa chọn yêu cầu — bấm <strong>Chọn</strong> ở danh sách trên.</p>`;
    const codeEl = $("assign-project-code");
    const reqEl = $("assign-request-id");
    const sidEl = $("assign-session-id");
    if (codeEl) codeEl.value = "";
    if (reqEl) reqEl.value = "";
    if (sidEl) sidEl.value = "";
    return;
  }
  const validators = adminUsersCache.filter((u) => u.role === "validator" && u.is_active !== false);
  const validatorParties = new Set(validators.map((u) => u.party_id).filter(Boolean));
  const delivered =
    item.deliveries?.length
      ? item.deliveries
          .filter((d) => !d.request_id || d.request_id === item.request_id)
          .map(
            (d) =>
              `${d.validator_username || d.validator_id} (party ${d.party_id}, ${d.status})`
          )
          .join(" · ")
      : "Chưa cấp share cho validator nào";
  let warn = !item.session_exists
    ? `<p class="hint err">⚠ Session BTE không tồn tại trên server.</p>`
    : "";
  const need = item.t_required || 0;
  if (need > validators.length || need > validatorParties.size) {
    warn +=
      `<p class="hint err">⚠ Cần <strong>${need}</strong> validator khác nhau — hiện có ${validators.length} tài khoản. ` +
      `Tạo thêm ở tab <strong>Người dùng</strong> (username + party).</p>`;
  }
  box.innerHTML =
    `<p><strong>Project:</strong> ${item.request_code} · User <strong>${item.username}</strong></p>` +
    (item.note ? `<p class="hint">Ghi chú User: ${escapeHtml(item.note)}</p>` : "") +
    `<p>Session: <code>${item.session_id || "—"}</code> · N=${item.n_parties || "?"} t=${item.t_required || "?"}</p>` +
    `<p>${bteApprovalLabel(item)}</p>` +
    `<p>Đã cấp: ${delivered}</p>` +
    warn;

  const codeEl = $("assign-project-code");
  const reqEl = $("assign-request-id");
  const sidEl = $("assign-session-id");
  if (codeEl) codeEl.value = item.request_code || "";
  if (reqEl) reqEl.value = String(item.request_id || "");
  if (sidEl) sidEl.value = item.session_id || "";
}

function renderBteAssignQueue(queue) {
  const box = $("bte-assign-queue");
  if (!box) return;
  if (!queue.length) {
    box.innerHTML =
      `<p class="hint">Không có yêu cầu BTE đang chờ. Khi User upload gói mã hóa BTE và gửi yêu cầu, mục sẽ xuất hiện ở đây.</p>`;
    return;
  }
  box.innerHTML = queue
    .map((item) => {
      const selected = selectedBteRequestId === item.request_id ? " selected" : "";
      const prog = bteApprovalLabel(item);
      const delivered = item.deliveries?.length
        ? ` · Đã cấp ${item.deliveries.length} validator`
        : "";
      const sessionHint = item.session_id
        ? `Session ${item.session_id.slice(0, 8)}…`
        : "Thiếu session";
      const warn = !item.session_exists ? ` · <span class="hint err">Session lỗi</span>` : "";
      return (
        `<div class="bte-queue-item${selected}" data-bte-req="${item.request_id}">` +
        `<div class="bte-queue-main">` +
        `<strong>${item.request_code}</strong> · ${item.username} · ${statusLabel(item.status)}` +
        `<div class="bte-queue-meta">${sessionHint} · ${prog}${delivered}${warn} · ${formatShortTime(item.created_at)}</div>` +
        `</div>` +
        `<button type="button" class="btn sm primary" data-pick-bte="${item.request_id}">Chọn</button>` +
        `</div>`
      );
    })
    .join("");

  box.querySelectorAll("[data-pick-bte]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = parseInt(btn.dataset.pickBte, 10);
      const item = queue.find((q) => q.request_id === id);
      if (item) selectBteRequestContext(item);
    });
  });
}

function selectBteRequestContext(item) {
  selectedBteRequestId = item?.request_id || null;
  renderBteAssignContext(item);
  renderBteAssignQueue(adminBteQueueCache);
  const userEl = $("assign-validator-username");
  if (userEl) userEl.value = "";
  updateAssignValidatorPreview();
}

async function loadBteAssignPanel() {
  if (currentUser?.role !== "admin") return;
  try {
    const [usersRes, queueRes] = await Promise.all([
      adminUsersCache.length ? Promise.resolve(null) : apiFetch("/api/auth/users"),
      apiFetch("/api/admin/bte-assign-queue"),
    ]);
    if (usersRes) {
      const usersData = await parseApiResponse(usersRes);
      adminUsersCache = usersData.users || [];
    }
    const queueData = await parseApiResponse(queueRes);
    adminBteQueueCache = queueData.queue || [];
    adminSessionsCache = queueData.sessions || [];
    renderBteAssignQueue(adminBteQueueCache);
    const current =
      adminBteQueueCache.find((q) => q.request_id === selectedBteRequestId) || null;
    if (current) selectBteRequestContext(current);
    else renderBteAssignContext(null);
  } catch (e) {
    const box = $("bte-assign-queue");
    if (box) box.innerHTML = `<p class="hint err">${errorMessage(e)}</p>`;
  }
}
function statusLabel(st) {
  const map = {
    pending: "Chờ xử lý",
    partial: "Đang thu share",
    ready: "Sẵn sàng giải mã",
    completed: "Hoàn tất",
    cancelled: "Đã hủy",
    rejected: "Đã từ chối",
  };
  return map[st] || st;
}

function bteApprovalCount(item) {
  if (item?.validator_approval_count != null) return item.validator_approval_count;
  if (Array.isArray(item?.shares) && item.shares.length) {
    return new Set(item.shares.map((s) => s.validator_id).filter((id) => id != null)).size;
  }
  return 0;
}

function bteApprovalLabel(item) {
  const t = item?.t_required ?? "?";
  const pool = item?.share_pool;
  if (pool) {
    const primary = pool.primary_validators ?? 0;
    const spare = pool.spare_validators ?? 0;
    let label = `Chính: ${primary}/${t}`;
    if (spare > 0) label += ` · Dự phòng: ${spare}`;
    return label;
  }
  const total = item?.n_parties ?? "?";
  return `Phê duyệt: ${bteApprovalCount(item)}/${total}`;
}

function isActiveRequest(r) {
  return !["completed", "cancelled", "rejected"].includes(r.status);
}

function renderUserCloseReason(r) {
  if (currentUser?.role !== "user" || r.user_id !== currentUser.id) return "";
  if (r.status === "rejected" && r.note) {
    return (
      `<div class="request-close-reason hint err">` +
      `<strong>Lý do từ chối:</strong> ${escapeHtml(r.note)}` +
      `</div>`
    );
  }
  if (r.status === "cancelled" && r.note) {
    return (
      `<div class="request-close-reason hint">` +
      `<strong>Lý do hủy:</strong> ${escapeHtml(r.note)}` +
      `</div>`
    );
  }
  return "";
}

function renderRequests(requests, box) {
  if (!box) return;
  if (!requests.length) {
    box.innerHTML = `<p class="hint">Chưa có yêu cầu nào.</p>`;
    return;
  }
  const role = currentUser?.role;
  box.innerHTML = requests
    .map((r) => {
      let prog =
        r.mode === "bte"
          ? bteApprovalLabel(r)
          : r.has_sbk
            ? "Đã có sbk"
            : "Chờ sbk";
      const fileHint = formatSelectedFilesLabel(r);
      if (fileHint) prog += ` · <span class="hint">${escapeHtml(fileHint)}</span>`;
      if (role === "validator" && r.mode === "bte") {
        const owner = r.owner_username ? `User <strong>${escapeHtml(r.owner_username)}</strong>` : "";
        const note = r.note ? ` · ${escapeHtml(r.note)}` : "";
        prog =
          `<strong>Project ${r.project_code || r.request_code}</strong> · ${owner}` +
          (note ? `<br><span class="hint">${note}</span>` : "") +
          `<br>${bteApprovalLabel(r)}`;
      }
      if (role === "admin" && r.mode === "bte" && isActiveRequest(r)) {
        prog += ` · <span class="hint">Cần <strong>Cấp BTE Share</strong> cho Validator trước khi họ phê duyệt</span>`;
      }
      let actions = "";
      if (isActiveRequest(r)) {
        if (role === "user" && r.user_id === currentUser.id) {
          actions += `<button type="button" class="btn sm danger" data-act="cancel-req" data-id="${r.id}">Hủy</button> `;
        }
        if (role === "admin" && r.mode === "be") {
          actions += `<button type="button" class="btn sm danger" data-act="cancel-req" data-id="${r.id}">Hủy</button> `;
          actions += `<button type="button" class="btn sm warn" data-act="reject-req" data-id="${r.id}">Từ chối</button> `;
        }
        if (role === "admin" && r.mode === "bte") {
          actions += `<button type="button" class="btn sm danger" data-act="cancel-req" data-id="${r.id}">Hủy</button> `;
        }
        if (role === "validator" && r.mode === "bte") {
          actions += `<button type="button" class="btn sm warn" data-act="reject-req" data-id="${r.id}">Từ chối</button> `;
        }
      }
      if (role === "admin" && r.mode === "be" && isActiveRequest(r) && !r.has_sbk) {
        actions += `<button type="button" class="btn sm" data-act="fulfill-be" data-id="${r.id}">Tạo sbk</button> `;
      }
      if (role === "validator" && r.mode === "bte" && isActiveRequest(r)) {
        const mine = (r.shares || []).some((s) => s.validator_id === currentUser.id);
        const canApprove = validatorCanApproveRequest(r);
        if (!canApprove) {
          actions += `<span class="hint err">Chưa có mảnh BTE cố định cho profile này</span> `;
        } else if (!mine) {
          actions += validatorBteShareActionsHtml(r, r.profile_id || r.session_id || "");
        } else {
          actions += `<span class="hint ok">✓ Đã gửi khóa</span> `;
        }
      }
      if (role === "user" && r.status === "ready") {
        actions += `<button type="button" class="btn sm success" data-act="decrypt-req" data-id="${r.id}">Tải file gốc</button> `;
      } else if (role === "user" && r.status === "completed") {
        actions += `<button type="button" class="btn sm success" data-act="download-req" data-id="${r.id}">Tải file gốc</button> `;
      } else if (r.status === "completed") {
        actions += `<button type="button" class="btn sm ghost" data-act="download-req" data-id="${r.id}">Tải ZIP</button>`;
      }
      if (
        (role === "user" && r.user_id === currentUser.id) ||
        role === "admin" ||
        (role === "validator" &&
          r.mode === "bte" &&
          (validatorCanApproveRequest(r) ||
            (r.shares || []).some((s) => s.validator_id === currentUser.id)))
      ) {
        actions += `<button type="button" class="btn sm danger ghost" data-act="delete-req" data-id="${r.id}" data-req-code="${escapeHtml(r.request_code)}">Xóa</button> `;
      }
      return (
        `<div class="request-item${role === "validator" ? " approval-card" : ""}">` +
        `<div class="request-head"><strong>${r.request_code}</strong> ` +
        `<span class="badge">${r.mode.toUpperCase()}</span> ` +
        `<span class="request-status">${statusLabel(r.status)}</span></div>` +
        `<div class="request-meta">${prog}</div>` +
        renderUserCloseReason(r) +
        `<div class="request-actions">${actions}</div></div>`
      );
    })
    .join("");

  box.querySelectorAll("[data-act]").forEach((btn) => {
    btn.addEventListener("click", () =>
      handleRequestAction(
        btn.dataset.act,
        parseInt(btn.dataset.id, 10),
        btn.dataset.session || "",
        btn.dataset.reqCode || "",
        btn.dataset.profile || ""
      )
    );
  });
}

async function deleteRequestRef(id, requestCode = "") {
  const ref =
    requestCode && String(requestCode).toUpperCase().startsWith("REQ-")
      ? requestCode
      : Number.isFinite(id) && id > 0
        ? String(id)
        : requestCode;
  if (!ref) throw new Error("Thiếu mã yêu cầu");
  return parseApiResponse(
    await apiFetch(`/api/requests/${encodeURIComponent(ref)}`, { method: "DELETE" })
  );
}

async function handleRequestAction(act, id, sessionId = "", requestCode = "", profileId = "") {
  try {
    if (act === "fulfill-be") {
      await parseApiResponse(await apiFetch(`/api/requests/${id}/fulfill-be`, { method: "POST" }));
    } else if (act === "prepare-share") {
      const data = await parseApiResponse(
        await apiFetch(`/api/requests/${id}/prepare-share`, { method: "POST" })
      );
      validatorPreparedShares.set(id, {
        party_id: data.party_id,
        pool_tier: data.pool_tier,
        files: data.files || [],
      });
      if (currentUser?.role === "validator") {
        const box = activeRequestsContainer();
        if (box) {
          const msg = document.createElement("p");
          msg.className = "hint ok";
          const names = (data.files || []).map((f) => `#${f.file_index} ${f.filename || ""}`).join(", ");
          const tier =
            data.pool_tier === "spare"
              ? " (sẽ vào hàng dự phòng)"
              : " (nhóm chính)";
          msg.textContent = `Đã tạo khóa PreDec${tier} cho ${names || "yêu cầu"}.`;
          box.prepend(msg);
        }
      }
    } else if (act === "submit-share") {
      const prep = validatorPreparedShares.get(id);
      if (!prep?.files?.length) {
        throw new Error("Chưa tạo khóa — bấm «Tạo khóa» trước");
      }
      await parseApiResponse(
        await apiFetch(`/api/requests/${id}/submit-share`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            files: prep.files.map((f) => ({ file_index: f.file_index, share: f.share })),
          }),
        })
      );
      validatorPreparedShares.delete(id);
      if (currentUser?.role === "validator") {
        const box = activeRequestsContainer();
        if (box) {
          const msg = document.createElement("p");
          msg.className = "hint ok";
          const tierNote =
            prep.pool_tier === "spare" ? "vào hàng dự phòng" : "vào nhóm chính";
          msg.textContent = `Đã gửi khóa ${tierNote} — chờ đủ validator chính (hệ thống tự giải mã + robust).`;
          box.prepend(msg);
        }
      }
    } else if (act === "decrypt-req") {
      const data = await parseApiResponse(
        await apiFetch(`/api/requests/${id}/decrypt`, { method: "POST" })
      );
      if (data.download_url) await authDownload(data.download_url, "decrypted.zip");
    } else if (act === "download-req") {
      await authDownload(`/api/requests/${id}/download`, "decrypted.zip");
    } else if (act === "cancel-req") {
      const note = window.prompt("Lý do hủy (tùy chọn):") ?? "";
      await parseApiResponse(
        await apiFetch(`/api/requests/${id}/cancel`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ note: note.trim() || null }),
        })
      );
    } else if (act === "reject-req") {
      const note = window.prompt("Lý do từ chối (tùy chọn):") ?? "";
      await parseApiResponse(
        await apiFetch(`/api/requests/${id}/reject`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ note: note.trim() || null }),
        })
      );
    } else if (act === "delete-req") {
      if (!window.confirm("Xóa vĩnh viễn yêu cầu này? Không hoàn tác.")) return;
      try {
        await deleteRequestRef(id, requestCode);
      } catch (e) {
        const msg = errorMessage(e, "");
        if (msg.includes("Không tìm thấy")) {
          await loadRequests();
          if (currentUser?.role === "validator") await loadValidatorWorkspace();
          alert("Yêu cầu không còn trong hệ thống (có thể đã bị xóa). Danh sách đã được làm mới.");
          return;
        }
        throw e;
      }
    }
    loadRequests();
    if (currentUser?.role === "validator") loadValidatorWorkspace();
  } catch (e) {
    alert(errorMessage(e, "Thao tác thất bại"));
  }
}

function auditActionBadge(action) {
  const roleMap = {
    "auth.": "ghost",
    "crypto.": "ok",
    "decrypt.": "primary",
    "crypto_profile.": "warn",
    "validation_key.": "warn",
    "user.": "ghost",
    "share.": "primary",
  };
  const prefix = Object.keys(roleMap).find((p) => (action || "").startsWith(p));
  return prefix ? roleMap[prefix] : "ghost";
}

function renderAuditLogEntry(l) {
  const badge = auditActionBadge(l.action);
  const label = escapeHtml(l.action_label || l.action || "—");
  const summary = escapeHtml(l.summary || "");
  const extra = l.summary_extra ? `<div class="request-meta hint">${escapeHtml(l.summary_extra)}</div>` : "";
  const actor = escapeHtml(l.actor_username || "hệ thống");
  const role = escapeHtml(l.actor_role || "—");
  const target =
    l.target_type && l.target_id
      ? `<span class="hint"> · ${escapeHtml(l.target_type)}#${escapeHtml(l.target_id)}</span>`
      : "";
  const time = formatShortTime(l.created_at);
  return (
    `<div class="request-item compact audit-entry">` +
    `<div class="request-head">` +
    `<span class="badge ${badge}">${label}</span> ` +
    `<span class="hint">${time}</span></div>` +
    `<div class="request-meta audit-summary"><strong>${summary || `${actor} (${role})`}</strong></div>` +
    extra +
    `<div class="request-meta hint">${actor} · ${role}${target}</div>` +
    `</div>`
  );
}

async function loadAuditLogs() {
  const box = $("audit-log-list");
  if (!box) return;
  try {
    const res = await apiFetch("/api/audit/logs?limit=80");
    const data = await parseApiResponse(res);
    const logs = data.logs || [];
    if (!logs.length) {
      box.innerHTML = `<p class="hint">Chưa có nhật ký.</p>`;
      return;
    }
    box.innerHTML = logs.map((l) => renderAuditLogEntry(l)).join("");
  } catch (e) {
    box.innerHTML = `<p class="hint err">${e.message}</p>`;
  }
}

let wsNotifications = null;

function connectNotifications() {
  if (!authToken || wsNotifications) return;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${location.host}/ws/notifications?token=${encodeURIComponent(authToken)}`;
  try {
    wsNotifications = new WebSocket(url);
    wsNotifications.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (
          [
            "decrypt_request",
            "share_received",
            "decrypt_ready",
            "share_delivery",
            "request_rejected",
            "request_cancelled",
            "request_deleted",
            "profile_share_assigned",
            "profile_share_revoked",
            "robust_blame",
          ].includes(msg.event)
        ) {
          loadRequests();
          if (currentUser?.role === "validator") loadValidatorWorkspace();
          if (currentUser?.role === "admin") {
            loadAuditLogs();
            loadAdminProfiles();
            loadAdminPanel();
          }
        }
        if (msg.event === "request_rejected" && currentUser?.role === "user" && msg.data?.note) {
          const el = $("encrypt-result");
          if (el) {
            showResult(
              el,
              `Yêu cầu <strong>${msg.data.request_code || ""}</strong> đã bị từ chối. Lý do: ${escapeHtml(msg.data.note)}`,
              false
            );
          }
        }
        if (msg.event === "decrypt_ready" && currentUser?.role === "user") {
          const el = $("encrypt-result");
          if (el) {
            showResult(
              el,
              `✓ Yêu cầu <strong>${msg.data.request_code}</strong> đã sẵn sàng — bấm Tải ZIP trong bảng yêu cầu.`
            );
          }
        }
      } catch {
        /* ignore */
      }
    };
    wsNotifications.onclose = () => {
      wsNotifications = null;
      setTimeout(connectNotifications, 5000);
    };
  } catch {
    /* ignore */
  }
}

async function loadAdminPanel() {
  try {
    const usersRes = await apiFetch("/api/auth/users");
    const usersData = await parseApiResponse(usersRes);
    adminUsersCache = usersData.users || [];
    renderAdminUsers(adminUsersCache);
    const uEl = $("stat-users");
    const vEl = $("stat-validators");
    if (uEl) uEl.textContent = String(adminUsersCache.length);
    if (vEl) vEl.textContent = String(adminUsersCache.filter((u) => u.role === "validator").length);
    await loadAdminValidationKeys();
  } catch (e) {
    const tbody = $("admin-users-table");
    if (tbody) tbody.innerHTML = `<tr><td colspan="7" class="hint err">${e.message}</td></tr>`;
  }
}

function renderAdminValidationKeys(keys) {
  const box = $("admin-validation-keys-list");
  if (!box) return;
  if (!keys.length) {
    box.innerHTML = `<p class="hint">Chưa cấp validation key nào — bấm <strong>Cấp key</strong> ở bảng người dùng.</p>`;
    return;
  }
  box.innerHTML = keys
    .map((k) => {
      const shares = k.profile_share_count || 0;
      const revokeBtn = k.can_revoke
        ? `<button type="button" class="btn sm danger ghost" data-revoke-vk="${k.user_id}" data-username="${escapeHtml(k.username || "")}">Thu hồi key</button>`
        : `<span class="hint">Đang giữ ${shares} mảnh BTE</span>`;
      return (
        `<div class="bte-queue-item">` +
        `<div class="bte-queue-head"><strong>${escapeHtml(k.username || "?")}</strong> · Party ${k.party_id ?? "—"}</div>` +
        `<div class="bte-queue-meta">Fingerprint: <code>${escapeHtml(k.key_fingerprint || "")}</code></div>` +
        `<div class="bte-queue-meta">Cấp lúc ${formatShortTime(k.created_at)} · Mảnh BTE: ${shares}</div>` +
        `<div class="bte-queue-actions">${revokeBtn}</div>` +
        `</div>`
      );
    })
    .join("");
  box.querySelectorAll("[data-revoke-vk]").forEach((btn) => {
    btn.addEventListener("click", () => {
      revokeValidatorKey(parseInt(btn.dataset.revokeVk, 10), btn.dataset.username);
    });
  });
}

async function loadAdminValidationKeys() {
  if (currentUser?.role !== "admin") return;
  try {
    const data = await parseApiResponse(await apiFetch("/api/admin/validation-keys"));
    renderAdminValidationKeys(data.validation_keys || []);
  } catch (e) {
    const box = $("admin-validation-keys-list");
    if (box) box.innerHTML = `<p class="hint err">${escapeHtml(e.message)}</p>`;
  }
}

function renderAdminProfiles(profiles) {
  const box = $("admin-profiles-list");
  const select = $("assign-profile-id");
  if (!profiles.length) {
    if (box) box.innerHTML = `<p class="hint">Chưa có profile — tạo profile mới ở trên.</p>`;
    if (select) select.innerHTML = `<option value="">— Chưa có profile —</option>`;
    return;
  }
  if (select) {
    select.innerHTML =
      `<option value="">— Chọn profile —</option>` +
      profiles
        .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label || p.id)}</option>`)
        .join("");
  }
  if (!box) return;
  box.innerHTML = profiles
    .map((p) => {
      const shares = p.shares_assigned ?? (p.shares || []).length;
      const ready = p.msk_wiped
        ? `<span class="pill ok">Sẵn sàng</span>`
        : `<span class="pill warn">Đang cấp mảnh (${shares}/${p.n})</span>`;
      const shareList = (p.shares || [])
        .map((s) => `${escapeHtml(s.username || "?")} (P${s.party_id})`)
        .join(", ");
      const deleteBtn = !p.msk_wiped
        ? `<button type="button" class="btn sm danger ghost" data-delete-profile="${escapeHtml(p.id)}">Xóa profile</button>`
        : "";
      return (
        `<div class="bte-queue-item">` +
        `<div class="bte-queue-head"><strong>${escapeHtml(p.label || p.id)}</strong> ${ready}</div>` +
        `<div class="bte-queue-meta"><code>${escapeHtml(p.id)}</code> · N=${p.n} t=${p.t} · tối đa ${p.ell_max} file/lô</div>` +
        `<div class="bte-queue-meta">Mảnh: ${shares}/${p.n}${shareList ? ` — ${shareList}` : ""}` +
        `${!p.msk_wiped ? ` · MSK tự xóa khi đủ ${p.n} mảnh` : ""}</div>` +
        `<div class="bte-queue-actions">${deleteBtn}</div>` +
        `</div>`
      );
    })
    .join("");
  box.querySelectorAll("[data-delete-profile]").forEach((btn) => {
    btn.addEventListener("click", () => deleteCryptoProfile(btn.dataset.deleteProfile));
  });
}

function renderAdminProfileShares(shares) {
  const box = $("admin-profile-shares-list");
  if (!box) return;
  if (!shares.length) {
    box.innerHTML = `<p class="hint">Chưa cấp mảnh nào — dùng form phía trên để cấp.</p>`;
    return;
  }
  box.innerHTML = shares
    .map((s) => {
      const status = s.msk_wiped
        ? `<span class="pill ok">Profile sẵn sàng</span>`
        : `<span class="pill warn">Chưa xóa MSK</span>`;
      const revokeBtn = s.can_revoke
        ? `<button type="button" class="btn sm danger ghost" data-revoke-share="${s.id}">Thu hồi</button>`
        : `<span class="hint">Không thu hồi được</span>`;
      return (
        `<div class="bte-queue-item">` +
        `<div class="bte-queue-head"><strong>${escapeHtml(s.validator_username)}</strong> · Party ${s.party_id} ${status}</div>` +
        `<div class="bte-queue-meta">Profile: <strong>${escapeHtml(s.profile_label || s.profile_id)}</strong> · <code>${escapeHtml(s.profile_id)}</code></div>` +
        `<div class="bte-queue-meta">N=${s.n} t=${s.t} · Cấp lúc ${formatShortTime(s.created_at)}</div>` +
        `<div class="bte-queue-actions">${revokeBtn}</div>` +
        `</div>`
      );
    })
    .join("");
  box.querySelectorAll("[data-revoke-share]").forEach((btn) => {
    btn.addEventListener("click", () => revokeProfileShare(parseInt(btn.dataset.revokeShare, 10)));
  });
}

async function loadAdminProfileShares() {
  if (currentUser?.role !== "admin") return;
  try {
    const data = await parseApiResponse(await apiFetch("/api/admin/crypto-profiles/shares"));
    renderAdminProfileShares(data.shares || []);
  } catch (e) {
    const box = $("admin-profile-shares-list");
    if (box) box.innerHTML = `<p class="hint err">${escapeHtml(e.message)}</p>`;
  }
}

async function revokeProfileShare(shareId) {
  if (!window.confirm(`Thu hồi mảnh #${shareId}? Validator sẽ mất quyền truy cập — có thể cấp lại sau.`)) return;
  try {
    await parseApiResponse(
      await apiFetch(`/api/admin/crypto-profiles/shares/${shareId}`, { method: "DELETE" })
    );
    showResult($("admin-assign-result"), `✓ Đã thu hồi mảnh #${shareId}`);
    loadAdminProfiles();
  } catch (e) {
    showResult($("admin-assign-result"), `✗ ${e.message}`, false);
  }
}

async function deleteCryptoProfile(profileId) {
  if (
    !window.confirm(
      `Xóa profile ${profileId}? Toàn bộ mảnh đã cấp sẽ bị thu hồi. Chỉ dùng khi profile chưa xóa MSK (đang thiết lập / test).`
    )
  )
    return;
  try {
    await parseApiResponse(
      await apiFetch(`/api/admin/crypto-profiles/${encodeURIComponent(profileId)}`, { method: "DELETE" })
    );
    showResult($("profile-create-result"), `✓ Đã xóa profile <code>${escapeHtml(profileId)}</code>`);
    loadAdminProfiles();
    loadUserEncryptOptions();
  } catch (e) {
    showResult($("profile-create-result"), `✗ ${e.message}`, false);
  }
}

async function loadAdminProfiles() {
  if (currentUser?.role !== "admin") return;
  try {
    const data = await parseApiResponse(await apiFetch("/api/admin/crypto-profiles"));
    adminProfilesCache = data.profiles || [];
    renderAdminProfiles(adminProfilesCache);
    const pEl = $("stat-profiles");
    if (pEl) pEl.textContent = String(adminProfilesCache.length);
    await loadAdminProfileShares();
  } catch (e) {
    const box = $("admin-profiles-list");
    if (box) box.innerHTML = `<p class="hint err">${e.message}</p>`;
  }
}

let editingUserId = null;

function openUserModal(user) {
  editingUserId = user?.id || null;
  $("user-modal-title").textContent = user ? "Sửa người dùng" : "Thêm người dùng";
  $("modal-user-name").value = user?.username || "";
  $("modal-user-name").disabled = Boolean(user);
  $("modal-user-email").value = user?.email || "";
  $("modal-user-pass").value = "";
  $("modal-user-pass").placeholder = user ? "Để trống nếu không đổi" : "≥ 6 ký tự";
  $("modal-user-role").value = user?.role === "validator" ? "validator" : "user";
  $("modal-user-party").value = user?.party_id || 1;
  $("modal-user-active").checked = user?.is_active !== false;
  $("modal-party-wrap").style.display =
    $("modal-user-role").value === "validator" ? "grid" : "none";
  $("modal-active-wrap").classList.toggle("hidden", !user);
  $("user-modal").classList.remove("hidden");
}

function closeUserModal() {
  $("user-modal")?.classList.add("hidden");
  editingUserId = null;
}

function renderAdminUsers(users) {
  const tbody = $("admin-users-table");
  if (!tbody) return;
  if (!users.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="hint">Chưa có người dùng.</td></tr>`;
    return;
  }
  tbody.innerHTML = users
    .map((u) => {
      let valKeyCell = `<span class="hint">—</span>`;
      if (u.role === "validator") {
        valKeyCell = u.has_validation_key
          ? `<span class="pill ok">Đã cấp</span> ` +
            `<button type="button" class="btn sm danger ghost" data-revoke-vk-inline="${u.id}" data-username="${escapeHtml(u.username)}">Thu hồi</button>`
          : `<button type="button" class="btn sm warn" data-gen-vk="${u.id}" data-username="${escapeHtml(u.username)}">Cấp key</button>`;
      }
      const actions =
        u.role === "admin"
          ? `<span class="hint">—</span>`
          : `<div class="table-actions">` +
            `<button type="button" class="btn sm ghost" data-edit-user="${u.id}">Sửa</button>` +
            `<button type="button" class="btn sm ghost" data-del-user="${u.id}">Xóa</button>` +
            `</div>`;
      return (
        `<tr>` +
        `<td><strong>${u.username}</strong></td>` +
        `<td>${u.email}</td>` +
        `<td><span class="role-pill ${u.role}">${u.role}</span></td>` +
        `<td>${u.party_id ?? "—"}</td>` +
        `<td>${valKeyCell}</td>` +
        `<td><span class="status-dot ${u.is_active !== false ? "on" : "off"}"></span>${u.is_active !== false ? "Hoạt động" : "Vô hiệu"}</td>` +
        `<td>${actions}</td>` +
        `</tr>`
      );
    })
    .join("");

  tbody.querySelectorAll("[data-gen-vk]").forEach((btn) => {
    btn.addEventListener("click", () => {
      provisionValidatorKey(parseInt(btn.dataset.genVk, 10), btn.dataset.username);
    });
  });
  tbody.querySelectorAll("[data-revoke-vk-inline]").forEach((btn) => {
    btn.addEventListener("click", () => {
      revokeValidatorKey(parseInt(btn.dataset.revokeVkInline, 10), btn.dataset.username);
    });
  });

  tbody.querySelectorAll("[data-edit-user]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const u = users.find((x) => x.id === parseInt(btn.dataset.editUser, 10));
      if (u) openUserModal(u);
    });
  });
  tbody.querySelectorAll("[data-del-user]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = parseInt(btn.dataset.delUser, 10);
      const u = users.find((x) => x.id === id);
      if (!confirm(`Vô hiệu hóa tài khoản ${u?.username}?`)) return;
      try {
        await parseApiResponse(await apiFetch(`/api/auth/users/${id}`, { method: "DELETE" }));
        loadAdminPanel();
      } catch (e) {
        alert(e.message);
      }
    });
  });
}

function updateAssignValidatorPreview() {
  const preview = $("assign-party-preview");
  const username = ($("assign-validator-username")?.value || "").trim();
  if (!preview) return;
  if (!username) {
    preview.textContent = "";
    return;
  }
  const user = adminUsersCache.find(
    (u) => u.role === "validator" && u.username.toLowerCase() === username.toLowerCase()
  );
  if (!user) {
    preview.innerHTML = `<span class="hint err">Không tìm thấy validator "${escapeHtml(username)}"</span>`;
    return;
  }
  if (!user.party_id) {
    preview.innerHTML = `<span class="hint err">Validator chưa có party_id</span>`;
    return;
  }
  if (!user.has_validation_key) {
    preview.innerHTML =
      `<span class="hint err">Validator chưa được cấp validation key — vào tab <strong>Người dùng</strong> bấm <strong>Cấp key</strong> trước.</span>`;
    return;
  }
  preview.innerHTML = `Sẽ cấp <strong>Party ${user.party_id}</strong> cho <strong>${escapeHtml(user.username)}</strong>`;
}

$("assign-validator-username")?.addEventListener("input", updateAssignValidatorPreview);
$("btn-refresh-validator-shares")?.addEventListener("click", () => loadValidatorWorkspace());

$("btn-create-profile")?.addEventListener("click", async () => {
  const btn = $("btn-create-profile");
  btn.disabled = true;
  try {
    const data = await parseApiResponse(
      await apiFetch("/api/admin/crypto-profiles", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: ($("profile-label")?.value || "BTE Profile").trim(),
          n: parseInt($("profile-n")?.value || "5", 10),
          t: parseInt($("profile-t")?.value || "3", 10),
          ell_max: parseInt($("profile-ell-max")?.value || "20", 10),
        }),
      })
    );
    showResult(
      $("profile-create-result"),
      `✓ Đã tạo profile <code>${escapeHtml(data.profile?.id || "")}</code> — cấp mảnh cho validator rồi xóa MSK.`
    );
    loadAdminProfiles();
  } catch (e) {
    showResult($("profile-create-result"), `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
  }
});

$("btn-refresh-profiles")?.addEventListener("click", () => loadAdminProfiles());
$("btn-refresh-profile-shares")?.addEventListener("click", () => loadAdminProfileShares());

$("btn-assign-profile-share")?.addEventListener("click", async () => {
  const profile_id = ($("assign-profile-id")?.value || "").trim();
  const validator_username = ($("assign-validator-username")?.value || "").trim();
  const party_id = parseInt($("assign-party-id")?.value || "1", 10);
  if (!profile_id) {
    showResult($("admin-assign-result"), "✗ Chọn profile", false);
    return;
  }
  if (!validator_username) {
    showResult($("admin-assign-result"), "✗ Nhập username validator", false);
    return;
  }
  try {
    const data = await parseApiResponse(
      await apiFetch(`/api/admin/crypto-profiles/${encodeURIComponent(profile_id)}/assign-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ validator_username, party_id }),
      })
    );
    const wiped = data.msk_auto_wiped ? " · <strong>MSK đã tự xóa</strong> — profile sẵn sàng" : "";
    showResult(
      $("admin-assign-result"),
      `✓ Đã cấp Party ${data.party_id} cho <strong>${escapeHtml(validator_username)}</strong>${wiped}`
    );
    $("assign-validator-username").value = "";
    loadAdminProfiles();
  } catch (e) {
    showResult($("admin-assign-result"), `✗ ${errorMessage(e)}`, false);
  }
});
$("btn-open-create-user")?.addEventListener("click", () => openUserModal(null));
$("user-modal-cancel")?.addEventListener("click", closeUserModal);
$("user-modal-backdrop")?.addEventListener("click", closeUserModal);
$("modal-user-role")?.addEventListener("change", () => {
  $("modal-party-wrap").style.display =
    $("modal-user-role").value === "validator" ? "grid" : "none";
});

$("user-modal-save")?.addEventListener("click", async () => {
  const role = $("modal-user-role").value;
  try {
    if (editingUserId) {
      const body = {
        email: $("modal-user-email").value.trim(),
        role,
        party_id: role === "validator" ? parseInt($("modal-user-party").value, 10) : null,
        is_active: $("modal-user-active").checked,
      };
      const pass = $("modal-user-pass").value;
      if (pass) body.password = pass;
      const data = await parseApiResponse(
        await apiFetch(`/api/auth/users/${editingUserId}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        })
      );
      closeUserModal();
      loadAdminPanel();
      return;
    } else {
      const data = await parseApiResponse(
        await apiFetch("/api/auth/users", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: $("modal-user-name").value.trim(),
            email: $("modal-user-email").value.trim(),
            password: $("modal-user-pass").value,
            role,
            party_id: role === "validator" ? parseInt($("modal-user-party").value, 10) : null,
          }),
        })
      );
      closeUserModal();
      loadAdminPanel();
      return;
    }
    closeUserModal();
    loadAdminPanel();
  } catch (e) {
    alert(e.message);
  }
});

document.querySelectorAll("[data-admin-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tab = btn.dataset.adminTab;
    document.querySelectorAll("[data-admin-tab]").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".dash-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `admin-tab-${tab}`);
    });
    if (tab === "requests" && currentUser?.role === "admin") loadRequests();
    if (tab === "profiles" && currentUser?.role === "admin") loadAdminProfiles();
    if (tab === "users" && currentUser?.role === "admin") loadAdminPanel();
  });
});

$("btn-refresh-audit")?.addEventListener("click", () => loadAuditLogs());
$("btn-refresh-validation-keys")?.addEventListener("click", () => loadAdminValidationKeys());

(async function boot() {
  await refreshMe();
})();
