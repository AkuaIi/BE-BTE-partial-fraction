let sessionId = null;
let secretDownloadUrl = null;
let setupEll = null;
let setupMode = null;
let setupN = null;
let setupT = null;
let bteShares = [];
let encryptedDone = false;
let userSessionEll = null;
let uploadedPackageFile = null;
let validatorDeliveriesCache = [];
let adminUsersCache = [];
let adminSessionsCache = [];
let adminBteQueueCache = [];
let selectedBteRequestId = null;
let selectedValidatorDeliveryId = null;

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
  if (currentUser.role === "user") restoreUserSession();
  if (currentUser.role === "admin") loadAdminPanel();
  if (currentUser.role === "admin") loadAuditLogs();
  connectNotifications();
}

const ROLE_BANNERS = {
  admin: "👑 Admin Console — Tạo session, quản lý user, xử lý yêu cầu BE.",
  validator: "🔑 Validator — Phê duyệt yêu cầu BTE trong hàng đợi.",
  user: "📁 User Portal — Nhập session_id → mã hóa → gửi yêu cầu → tải ZIP.",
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

async function restoreUserSession() {
  const saved = localStorage.getItem("user_session_id");
  const input = $("user-session-id");
  if (saved && input) input.value = saved;
  if (!saved) return;
  try {
    const res = await apiFetch(`/api/session/${encodeURIComponent(saved)}/check`);
    const data = await parseApiResponse(res);
    sessionId = saved;
    userSessionEll = data.ell || 8;
    const encBtn = $("btn-encrypt");
    if (encBtn) encBtn.disabled = false;
    if (data.has_package) {
      encryptedDone = true;
      updateUserWizard(2);
    }
    const statusEl = $("user-session-status");
    if (statusEl) {
      statusEl.innerHTML = `✓ Session: <code>${saved}</code> (${data.mode?.toUpperCase() || ""})`;
    }
  } catch {
    /* session hết hạn */
  }
}

function activeRequestsContainer() {
  const role = currentUser?.role;
  if (role === "admin") return $("requests-list") || document.querySelector("#dashboard-admin .requests-slot");
  if (role === "validator") return document.querySelector("#dashboard-validator .requests-slot");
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
  const el = $("ell");
  const fromInput = el ? parseInt(el.value, 10) : NaN;
  if (currentUser?.role === "user" && userSessionEll) return userSessionEll;
  return setupEll ?? (Number.isFinite(fromInput) ? fromInput : 8);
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
  const status = $("package-upload-status");
  if (status) status.textContent = "";
  const crBtn = $("btn-create-request");
  if (crBtn) crBtn.disabled = true;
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

$("btn-setup")?.addEventListener("click", async () => {
  const btn = $("btn-setup");
  const fd = new FormData();
  fd.append("mode", $("mode").value);
  fd.append("ell", $("ell").value);
  fd.append("n", $("n").value);
  fd.append("t", $("t").value);

  btn.disabled = true;
  btn.textContent = "Đang tạo session…";
  showResult($("setup-result"), "⏳ Đang khởi tạo phiên mã hóa…", true);

  try {
    const res = await apiFetch("/api/setup", { method: "POST", body: fd });
    let data;
    try {
      data = await res.json();
    } catch {
      throw new Error("Server trả về lỗi — kiểm tra terminal hoặc F5 trang");
    }
    if (!res.ok) throw new Error(data.detail || "Setup failed");

    sessionId = data.session_id;
    secretDownloadUrl = data.secret_download_url;
    setupEll = data.ell;
    setupMode = data.mode;
    setupN = data.n || null;
    setupT = data.t || null;

    const bteNote =
      data.mode === "bte"
        ? `<br><span class="hint">BTE: vào tab <strong>Cấp BTE Share</strong> gán party cho Validator.</span>`
        : "";

    showResult(
      $("setup-result"),
      `✓ Session đã tạo` +
        `<div class="session-chip">` +
        `<code id="active-session-display">${sessionId}</code>` +
        `<button type="button" class="btn sm primary" id="btn-copy-session">Copy session_id</button>` +
        `</div>` +
        `<div class="session-meta">` +
        `<span class="pill">${data.mode.toUpperCase()}</span>` +
        `<span class="pill">ℓ=${data.ell}</span>` +
        (data.n ? `<span class="pill">N=${data.n}, t=${data.t}</span>` : "") +
        `</div>` +
        bteNote +
        `<br><span class="hint">Gửi <strong>session_id</strong> cho User — User sẽ tự mã hóa file.</span>`
    );
    $("btn-copy-session")?.addEventListener("click", () => {
      copyText(sessionId);
      $("btn-copy-session").textContent = "Đã copy!";
      setTimeout(() => ($("btn-copy-session").textContent = "Copy session_id"), 2000);
    });
    loadAdminPanel();
  } catch (e) {
    showResult($("setup-result"), `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.textContent = "Tạo Session mới";
  }
});

async function runEncrypt(clickedBtn) {
  const resultEl = getEncryptResultEl();
  if (!sessionId) {
    showResult(resultEl, "Chạy Setup trước hoặc nhập session_id", false);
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
    showResult(resultEl, `Chỉ được tối đa ${ell} file (ℓ đã Setup).`, false);
    return;
  }

  const fd = new FormData();
  fd.append("session_id", sessionId);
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

    showResult(
      resultEl,
      `✓ Đã mã hóa <strong>${data.files_encrypted}</strong> file.` +
        `<br>` +
        downloadBtnHtml(
          data.download_url || `/api/download/${encodeURIComponent(sessionId)}`,
          "⬇ Tải gói mã hóa",
          `encrypted_${sessionId}.json`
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

$("btn-demo-file")?.addEventListener("click", () => {
  const input = getFileInput();
  if (!input) return;
  const text =
    "File mẫu demo — Batch Encryption\n" +
    "Dùng để thử mã hóa, không cần file thật.\n" +
    `Tạo lúc: ${new Date().toLocaleString("vi-VN")}`;
  const file = new File([text], "demo_sample.txt", { type: "text/plain" });
  const dt = new DataTransfer();
  dt.items.add(file);
  input.files = dt.files;
  renderSelectedFiles();
});

$("btn-use-session")?.addEventListener("click", async () => {
  const sid = $("user-session-id").value.trim();
  if (!sid) {
    $("user-session-status").textContent = "Nhập session_id từ admin";
    return;
  }
  const statusEl = $("user-session-status");
  const btn = $("btn-use-session");
  btn.disabled = true;
  statusEl.textContent = "Đang kiểm tra session…";
  try {
    const res = await apiFetch(`/api/session/${encodeURIComponent(sid)}/check`);
    const data = await parseApiResponse(res);
    sessionId = sid;
    localStorage.setItem("user_session_id", sid);
    userSessionEll = data.ell || 8;
    $("btn-encrypt").disabled = false;
    statusEl.innerHTML = `✓ Session: <code>${sid}</code> (${data.mode?.toUpperCase() || ""}, ℓ=${userSessionEll})`;
    if (data.has_package) {
      encryptedDone = true;
      updateUserWizard(2);
      showResult(
        getEncryptResultEl(),
        `✓ Session đã có gói mã hóa — tải lại hoặc upload gói ở mục <strong>② Yêu cầu giải mã</strong>.`
      );
    } else {
      encryptedDone = false;
      updateUserWizard(2);
    }
  } catch (e) {
    sessionId = "";
    $("btn-encrypt").disabled = true;
    statusEl.innerHTML = `<span class="err">✗ ${e.message}</span>`;
  } finally {
    btn.disabled = false;
  }
});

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
    const sidInput = $("decrypt-session-id");
    if (data.session_id && sidInput && !sidInput.value.trim()) {
      sidInput.value = data.session_id;
    }
    if (statusEl) {
      statusEl.innerHTML =
        `✓ <strong>${data.mode.toUpperCase()}</strong> · ${data.files.length} file · ℓ=${data.ell || "?"}` +
        (data.session_id ? ` · session <code>${data.session_id}</code>` : "");
    }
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
  const sid = ($("decrypt-session-id")?.value || "").trim();

  const btn = $("btn-create-request");
  const prev = btn?.textContent;
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Đang gửi…";
  }
  try {
    const fd = new FormData();
    fd.append("encrypted_package", uploadedPackageFile);
    if (sid) fd.append("session_id", sid);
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

async function loadValidatorDeliveries() {
  if (currentUser?.role !== "validator") return;
  try {
    const data = await parseApiResponse(await apiFetch("/api/keys/deliveries"));
    const prev = selectedValidatorDeliveryId;
    validatorDeliveriesCache = data.deliveries || [];
    if (!validatorDeliveriesCache.some((d) => d.id === prev)) {
      selectedValidatorDeliveryId = validatorDeliveriesCache[0]?.id ?? null;
    }
    renderValidatorShares(validatorDeliveriesCache);
    renderValidatorShareDetail(getSelectedValidatorDelivery());
  } catch {
    validatorDeliveriesCache = [];
    selectedValidatorDeliveryId = null;
    renderValidatorShares([]);
    renderValidatorShareDetail(null);
  }
}

function getSelectedValidatorDelivery() {
  return validatorDeliveriesCache.find((d) => d.id === selectedValidatorDeliveryId) || null;
}

function hasDeliveryForRequest(requestId, sessionId) {
  return validatorDeliveriesCache.some(
    (d) =>
      d.request_id === requestId ||
      (!d.request_id && d.session_id === sessionId)
  );
}

function validatorDeliveryStatusLabel(d) {
  if (d.approved_by_me) return "Đã phê duyệt";
  if (d.status === "delivered") return "Share đã dùng";
  if (d.request_status === "completed") return "Hoàn tất";
  if (d.request_status === "cancelled") return "Đã hủy";
  if (d.request_status === "rejected") return "Đã từ chối";
  return "Chờ phê duyệt";
}

function selectValidatorDelivery(deliveryId) {
  selectedValidatorDeliveryId = deliveryId;
  renderValidatorShares(validatorDeliveriesCache);
  renderValidatorShareDetail(getSelectedValidatorDelivery());
}

function renderValidatorShareDetail(d) {
  const box = $("validator-share-detail");
  if (!box) return;
  if (!d) {
    box.innerHTML = `<p class="hint">Bấm một project ở trên để xem chi tiết và thao tác.</p>`;
    return;
  }

  const project = d.project_code || `Session ${(d.session_id || "").slice(0, 8)}…`;
  const owner = d.owner_username
    ? `<p><strong>User:</strong> ${escapeHtml(d.owner_username)}</p>`
    : `<p class="hint">Chưa gắn yêu cầu giải mã — chỉ có share theo session.</p>`;
  const note = d.request_note
    ? `<p><strong>Ghi chú:</strong> ${escapeHtml(d.request_note)}</p>`
    : "";
  const prog =
    d.t_required != null
      ? `<p><strong>Tiến độ share:</strong> ${d.share_count || 0}/${d.t_required}` +
        (d.n_parties ? ` · N=${d.n_parties}` : "") +
        `</p>`
      : "";
  const reqStatus = d.request_status
    ? `<p><strong>Trạng thái yêu cầu:</strong> ${statusLabel(d.request_status)}</p>`
    : "";
  const deliveryStatus = `<p><strong>Share của bạn:</strong> ${validatorDeliveryStatusLabel(d)} · Party ${d.party_id}</p>`;
  const times = [
    d.request_created_at ? `Tạo yêu cầu: ${formatShortTime(d.request_created_at)}` : null,
    d.created_at ? `Cấp share: ${formatShortTime(d.created_at)}` : null,
    d.delivered_at ? `Dùng share: ${formatShortTime(d.delivered_at)}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const canApprove =
    d.request_id &&
    !d.approved_by_me &&
    d.request_status &&
    !["completed", "cancelled", "rejected"].includes(d.request_status);

  let actions = "";
  if (canApprove) {
    actions += `<button type="button" class="btn sm primary" id="btn-detail-approve-project">Phê duyệt project</button>`;
  }
  if (d.request_id || d.project_code) {
    actions += `<button type="button" class="btn sm danger" id="btn-detail-delete-project">Xóa project</button>`;
  } else {
    actions += `<button type="button" class="btn sm danger ghost" id="btn-detail-revoke-share">Gỡ share</button>`;
  }

  box.innerHTML =
    `<p class="step-label">Chi tiết project</p>` +
    `<h3 style="margin:0.25rem 0 0.75rem">${escapeHtml(project)}</h3>` +
    owner +
    note +
    `<p><strong>Session:</strong> <code>${escapeHtml(d.session_id || "—")}</code></p>` +
    prog +
    reqStatus +
    deliveryStatus +
    (times ? `<p class="hint">${times}</p>` : "") +
    `<div class="validator-share-detail-actions">${actions}</div>`;

  $("btn-detail-approve-project")?.addEventListener("click", () =>
    handleRequestAction("approve-req", d.request_id, d.session_id || "")
  );
  $("btn-detail-delete-project")?.addEventListener("click", () =>
    handleValidatorDeleteProject(d)
  );
  $("btn-detail-revoke-share")?.addEventListener("click", () => handleValidatorRevokeShare(d.id));
}

async function handleValidatorDeleteProject(d) {
  const label = d.project_code || `project #${d.request_id}`;
  if (!window.confirm(`Xóa vĩnh viễn ${label}? Không hoàn tác.`)) return;
  try {
    await deleteRequestRef(d.request_id, d.project_code || "");
    selectedValidatorDeliveryId = null;
    await loadValidatorDeliveries();
    await loadRequests();
  } catch (e) {
    const msg = errorMessage(e, "");
    if (msg.includes("Không tìm thấy")) {
      selectedValidatorDeliveryId = null;
      await loadValidatorDeliveries();
      await loadRequests();
      alert("Project không còn trong hệ thống. Danh sách đã được làm mới.");
      return;
    }
    alert(errorMessage(e, "Không xóa được project"));
  }
}

async function handleValidatorRevokeShare(deliveryId) {
  if (!window.confirm("Gỡ share này khỏi danh sách của bạn?")) return;
  try {
    await parseApiResponse(
      await apiFetch(`/api/keys/deliveries/${deliveryId}`, { method: "DELETE" })
    );
    if (selectedValidatorDeliveryId === deliveryId) selectedValidatorDeliveryId = null;
    await loadValidatorDeliveries();
    await loadRequests();
  } catch (e) {
    alert(errorMessage(e, "Không gỡ được share"));
  }
}

function renderValidatorShares(deliveries) {
  const box = $("validator-shares-list");
  if (!box) return;
  if (!deliveries.length) {
    box.innerHTML =
      `<p class="hint">Chưa có BTE share nào. Admin cấp share theo <strong>project</strong> (mã yêu cầu) sẽ hiện ở đây.</p>`;
    return;
  }
  box.innerHTML = deliveries
    .map((d) => {
      const project = d.project_code || `Session ${(d.session_id || "").slice(0, 8)}…`;
      const owner = d.owner_username ? ` · ${escapeHtml(d.owner_username)}` : "";
      const selected = selectedValidatorDeliveryId === d.id ? " selected" : "";
      const statusClass = d.approved_by_me || d.status === "delivered" ? " ok" : "";
      return (
        `<div class="validator-share-item${selected}" data-delivery-id="${d.id}" role="button" tabindex="0">` +
        `<div class="validator-share-main">` +
        `<strong>${escapeHtml(project)}</strong>${owner}` +
        `<div class="validator-share-meta">Party ${d.party_id} · Session ${(d.session_id || "").slice(0, 8)}…</div>` +
        `</div>` +
        `<span class="validator-share-status-pill${statusClass}">${validatorDeliveryStatusLabel(d)}</span>` +
        `</div>`
      );
    })
    .join("");

  box.querySelectorAll("[data-delivery-id]").forEach((el) => {
    const pick = () => selectValidatorDelivery(parseInt(el.dataset.deliveryId, 10));
    el.addEventListener("click", pick);
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        pick();
      }
    });
  });
}

async function loadRequests() {
  const box = activeRequestsContainer();
  if (!box) return;
  try {
    if (currentUser?.role === "validator") await loadValidatorDeliveries();
    const res = await apiFetch(`/api/requests?_=${Date.now()}`);
    const data = await parseApiResponse(res);
    const requests = data.requests || [];
    renderRequests(requests, box);
    if (currentUser?.role === "validator") {
      const pending = requests.filter(
        (r) =>
          r.mode === "bte" &&
          !(r.shares || []).some((s) => s.validator_id === currentUser.id) &&
          !["completed", "cancelled", "rejected"].includes(r.status)
      ).length;
      const done = requests.filter((r) =>
        (r.shares || []).some((s) => s.validator_id === currentUser.id)
      ).length;
      const pEl = $("stat-validator-pending");
      const dEl = $("stat-validator-done");
      if (pEl) pEl.textContent = String(pending);
      if (dEl) dEl.textContent = String(done);
    }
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
    `<p>Share phê duyệt: ${item.share_count}/${item.t_required || "?"}</p>` +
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
      const prog = `Share ${item.share_count}/${item.t_required || "?"}`;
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
          ? `Share: ${r.share_count}/${r.t_required || "?"}`
          : r.has_sbk
            ? "Đã có sbk"
            : "Chờ sbk";
      if (role === "validator" && r.mode === "bte") {
        const owner = r.owner_username ? `User <strong>${escapeHtml(r.owner_username)}</strong>` : "";
        const note = r.note ? ` · ${escapeHtml(r.note)}` : "";
        prog =
          `<strong>Project ${r.project_code || r.request_code}</strong> · ${owner}` +
          (note ? `<br><span class="hint">${note}</span>` : "") +
          `<br>Share: ${r.share_count}/${r.t_required || "?"}`;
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
          actions +=
            `<button type="button" class="btn sm primary" data-act="goto-bte-share" data-id="${r.id}" ` +
            `data-session="${r.session_id || ""}">Cấp BTE Share</button> `;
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
        const hasDelivery = hasDeliveryForRequest(r.id, r.session_id);
        if (!hasDelivery) {
          actions += `<span class="hint err">Chưa được Admin cấp share cho project này</span> `;
        } else if (!mine) {
          actions +=
            `<button type="button" class="btn sm primary" data-act="approve-req" data-id="${r.id}" ` +
            `data-session="${r.session_id || ""}">Phê duyệt project</button> `;
        } else {
          actions += `<span class="hint ok">✓ Đã phê duyệt project này</span> `;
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
          (hasDeliveryForRequest(r.id, r.session_id) ||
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
        btn.dataset.reqCode || ""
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

async function handleRequestAction(act, id, sessionId = "", requestCode = "") {
  try {
    if (act === "fulfill-be") {
      await parseApiResponse(await apiFetch(`/api/requests/${id}/fulfill-be`, { method: "POST" }));
    } else if (act === "approve-req") {
      if (!window.validatorKeys) throw new Error("Thiếu module validator-keys.js");
      const res = await window.validatorKeys.approveRequestWithDelivery(apiFetch, id, sessionId);
      await parseApiResponse(res);
      if (currentUser?.role === "validator") {
        const box = activeRequestsContainer();
        if (box) {
          const msg = document.createElement("p");
          msg.className = "hint ok";
          msg.textContent = "Đã phê duyệt yêu cầu BTE.";
          box.prepend(msg);
        }
      }
    } else if (act === "submit-share") {
      await parseApiResponse(await apiFetch(`/api/requests/${id}/submit-share`, { method: "POST" }));
    } else if (act === "decrypt-req") {
      const data = await parseApiResponse(
        await apiFetch(`/api/requests/${id}/decrypt`, { method: "POST" })
      );
      if (data.download_url) await authDownload(data.download_url, "decrypted.zip");
    } else if (act === "download-req") {
      await authDownload(`/api/requests/${id}/download`, "decrypted.zip");
    } else if (act === "goto-bte-share") {
      document.querySelector('[data-admin-tab="bte"]')?.click();
      selectedBteRequestId = id;
      await loadBteAssignPanel();
      const found = adminBteQueueCache.find((q) => q.request_id === id);
      if (found) selectBteRequestContext(found);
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
          if (currentUser?.role === "validator") await loadValidatorDeliveries();
          alert("Yêu cầu không còn trong hệ thống (có thể đã bị xóa). Danh sách đã được làm mới.");
          return;
        }
        throw e;
      }
    }
    loadRequests();
    if (currentUser?.role === "validator") loadValidatorDeliveries();
  } catch (e) {
    alert(errorMessage(e, "Thao tác thất bại"));
  }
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
    box.innerHTML = logs
      .map(
        (l) =>
          `<div class="request-item compact">` +
          `<div class="request-head"><strong>${l.action}</strong> ` +
          `<span class="hint">${l.created_at}</span></div>` +
          `<div class="request-meta">${l.actor_username || "system"} (${l.actor_role || "—"})` +
          `${l.target_type ? ` → ${l.target_type}#${l.target_id}` : ""}</div>` +
          `</div>`
      )
      .join("");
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
          ["decrypt_request", "share_received", "decrypt_ready", "share_delivery", "request_rejected", "request_cancelled", "request_deleted"].includes(
            msg.event
          )
        ) {
          loadRequests();
          if (currentUser?.role === "validator") loadValidatorDeliveries();
          if (currentUser?.role === "admin") loadAuditLogs();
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
    const [usersRes, sessRes] = await Promise.all([
      apiFetch("/api/auth/users"),
      apiFetch("/api/admin/sessions"),
    ]);
    const usersData = await parseApiResponse(usersRes);
    const sessData = await parseApiResponse(sessRes);
    adminUsersCache = usersData.users || [];
    adminSessionsCache = sessData.sessions || [];
    renderAdminUsers(adminUsersCache);
    const uEl = $("stat-users");
    const vEl = $("stat-validators");
    const sEl = $("stat-sessions");
    if (uEl) uEl.textContent = String(adminUsersCache.length);
    if (vEl) vEl.textContent = String(adminUsersCache.filter((u) => u.role === "validator").length);
    if (sEl) sEl.textContent = String(adminSessionsCache.length);
  } catch (e) {
    const tbody = $("admin-users-table");
    if (tbody) tbody.innerHTML = `<tr><td colspan="6" class="hint err">${e.message}</td></tr>`;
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
    tbody.innerHTML = `<tr><td colspan="6" class="hint">Chưa có người dùng.</td></tr>`;
    return;
  }
  tbody.innerHTML = users
    .map((u) => {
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
        `<td><span class="status-dot ${u.is_active !== false ? "on" : "off"}"></span>${u.is_active !== false ? "Hoạt động" : "Vô hiệu"}</td>` +
        `<td>${actions}</td>` +
        `</tr>`
      );
    })
    .join("");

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
  preview.innerHTML = `Sẽ cấp <strong>Party ${user.party_id}</strong> cho <strong>${escapeHtml(user.username)}</strong>`;
}

$("assign-validator-username")?.addEventListener("input", updateAssignValidatorPreview);
$("btn-refresh-validator-shares")?.addEventListener("click", () => loadValidatorDeliveries());

$("btn-assign-party")?.addEventListener("click", async () => {
  const request_id = parseInt($("assign-request-id")?.value || "", 10);
  const validator_username = ($("assign-validator-username")?.value || "").trim();

  if (!Number.isFinite(request_id)) {
    showResult($("admin-assign-result"), "✗ Chọn project (yêu cầu BTE) ở danh sách trên", false);
    return;
  }
  if (!validator_username) {
    showResult($("admin-assign-result"), "✗ Nhập username validator", false);
    return;
  }

  try {
    const user = adminUsersCache.find(
      (u) =>
        u.role === "validator" &&
        u.username.toLowerCase() === validator_username.toLowerCase()
    );
    const data = await parseApiResponse(
      await apiFetch("/api/admin/assign-party-from-session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          request_id,
          validator_username,
          user_id: user?.id,
          session_id: ($("assign-session-id")?.value || "").trim(),
          party_id: user?.party_id,
        }),
      })
    );
    showResult(
      $("admin-assign-result"),
      `✓ Đã cấp BTE share cho <strong>${escapeHtml(data.validator_username || validator_username)}</strong> (party ${data.party_id})`
    );
    $("assign-validator-username").value = "";
    updateAssignValidatorPreview();
    loadBteAssignPanel();
    loadAdminPanel();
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
      await parseApiResponse(
        await apiFetch(`/api/auth/users/${editingUserId}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        })
      );
    } else {
      await parseApiResponse(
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
    if (tab === "bte" && currentUser?.role === "admin") loadBteAssignPanel();
  });
});

$("btn-refresh-bte-queue")?.addEventListener("click", () => loadBteAssignPanel());

$("btn-refresh-audit")?.addEventListener("click", () => loadAuditLogs());

(async function boot() {
  await refreshMe();
})();
