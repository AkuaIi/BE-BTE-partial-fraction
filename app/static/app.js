let sessionId = null;
let secretDownloadUrl = null;
let setupEll = null;
let setupMode = null;
let setupN = null;
let setupT = null;
let bteShares = [];
let encryptedDone = false;

const $ = (id) => document.getElementById(id);

function showResult(el, msg, ok = true) {
  el.innerHTML = msg;
  el.className = `result show ${ok ? "ok" : "err"}`;
}

function parseEll() {
  const fromInput = parseInt($("ell").value, 10);
  return setupEll ?? (Number.isFinite(fromInput) ? fromInput : 8);
}

function isBteMode() {
  return setupMode === "bte" || ($("mode").value === "bte" && !setupMode);
}

function updateFlowPanels() {
  const bte = isBteMode();
  $("be-predec-panel").classList.toggle("hidden", bte);
  $("bte-predec-panel").classList.toggle("hidden", !bte);
  $("be-decrypt-panel").classList.toggle("hidden", bte);
  $("bte-decrypt-panel").classList.toggle("hidden", !bte);
  $("predec-title").textContent = bte ? "PreDec — Share từng party (BTE)" : "PreDec — Tạo sbk (BE thủ công)";
  $("decrypt-title").textContent = bte ? "Dec — Ghép share & giải mã (BTE)" : "Dec — Giải mã thủ công (BE)";
  if (bte && setupT) {
    $("bte-decrypt-hint").innerHTML =
      `Tick party bên dưới <em>hoặc</em> dán share thủ công (mỗi dòng <code>party_id:share</code>). Cần đủ t=${setupT} party.`;
  }
}

function updateFilesHint() {
  const ell = parseEll();
  const modeLabel = isBteMode() ? "BTE" : "BE";
  $("encrypt-hint").innerHTML =
    `Chọn <strong>1 đến ${ell} file</strong> (tối đa theo ℓ đã Setup). ` +
    `Giữ <kbd>Ctrl</kbd> (Windows) hoặc <kbd>⌘</kbd> (Mac) để chọn nhiều file. ` +
    `Mỗi file: AES-GCM + ${modeLabel}.`;
}

function renderSelectedFiles() {
  const files = $("files").files;
  const ell = parseEll();
  const el = $("files-selected");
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
  $("share-modal-close").addEventListener("click", () => $("share-modal").classList.add("hidden"));
  $("share-modal-backdrop").addEventListener("click", () => $("share-modal").classList.add("hidden"));
  $("share-modal-copy").addEventListener("click", async () => {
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

$("mode").addEventListener("change", () => {
  const isBte = $("mode").value === "bte";
  document.querySelectorAll(".bte-only").forEach((el) => {
    el.classList.toggle("hidden", !isBte);
  });
  if (!setupMode) updateFlowPanels();
  updateFilesHint();
});

$("ell").addEventListener("input", updateFilesHint);
$("files").addEventListener("change", renderSelectedFiles);
$("secret-key-bte-dec").addEventListener("input", () => {
  const s = $("secret-key-bte-dec").value.trim();
  if (!s) {
    if (bteShares.length) renderBtePartyPick();
    else {
      const secret = $("secret-key-bte").value.trim();
      if (secret && isBteSecretJson(secret)) renderBtePartyPickFromSecret(secret);
    }
    updateBteDecryptModeHint("session");
    return;
  }
  if (isBteSecretJson(s)) {
    renderBtePartyPickFromSecret(s);
    return;
  }
  const manual = parseManualShareLines(s);
  if (manual) {
    if (bteShares.length) renderBtePartyPick();
    else {
      const secret = $("secret-key-bte").value.trim();
      if (secret && isBteSecretJson(secret)) renderBtePartyPickFromSecret(secret);
    }
    $("btn-bte-decrypt").disabled = false;
    updateBteDecryptModeHint("shares", manual.length);
  }
});

$("pkg-decrypt-bte").addEventListener("change", () => {
  if ($("pkg-decrypt-bte").files[0]) $("btn-bte-decrypt").disabled = false;
});

$("btn-setup").addEventListener("click", async () => {
  const btn = $("btn-setup");
  const fd = new FormData();
  fd.append("mode", $("mode").value);
  fd.append("ell", $("ell").value);
  fd.append("n", $("n").value);
  fd.append("t", $("t").value);

  btn.disabled = true;
  btn.textContent = "Đang chạy Setup…";
  showResult($("setup-result"), "⏳ Setup đang chạy (BTE có thể mất vài giây)…", true);

  try {
    const res = await fetch("/api/setup", { method: "POST", body: fd });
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
    encryptedDone = false;
    bteShares = [];

    $("btn-encrypt").disabled = false;
    $("btn-predec-manual").disabled = false;
    $("btn-bte-shares").disabled = setupMode !== "bte";
    $("btn-bte-decrypt").disabled = true;
    $("bte-shares-list").innerHTML = "";
    $("bte-party-pick").innerHTML = "";
    updateFlowPanels();
    updateFilesHint();
    renderSelectedFiles();

    const modeNote =
      data.mode === "bte"
        ? `<br><span class="hint">BTE: Enc → Bước 3–4 upload <code>encrypted_batch.json</code> + <code>secret_key.json</code>.</span>`
        : "";

    showResult(
      $("setup-result"),
      `✓ Setup thành công<br>Session: <code>${sessionId}</code><br>` +
        `<a href="${secretDownloadUrl}" target="_blank"><strong>⬇ Tải secret_key.json</strong></a><br>` +
        `Mode: <strong>${data.mode}</strong> · ℓ=${data.ell}` +
        (data.n ? ` · N=${data.n}, t=${data.t}` : "") +
        modeNote
    );
  } catch (e) {
    showResult($("setup-result"), `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.textContent = "Chạy Setup";
  }
});

$("btn-encrypt").addEventListener("click", async () => {
  if (!sessionId) {
    showResult($("encrypt-result"), "Chạy Setup trước", false);
    return;
  }
  const files = $("files").files;
  const ell = parseEll();
  if (!files.length) {
    showResult($("encrypt-result"), "Chọn ít nhất 1 file", false);
    return;
  }
  if (files.length > ell) {
    showResult($("encrypt-result"), `Chỉ được tối đa ${ell} file (ℓ đã Setup).`, false);
    return;
  }

  const fd = new FormData();
  fd.append("session_id", sessionId);
  for (const f of files) fd.append("files", f);

  const btn = $("btn-encrypt");
  btn.disabled = true;
  btn.textContent = "Đang mã hóa…";

  try {
    const res = await fetch("/api/encrypt", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Encrypt failed");

    encryptedDone = true;
    bteShares = [];
    $("bte-shares-list").innerHTML = "";
    $("bte-party-pick").innerHTML = "";
    if (setupMode === "bte") {
      $("btn-bte-shares").disabled = false;
      $("btn-bte-decrypt").disabled = true;
    }

    const bteNext =
      setupMode === "bte"
        ? `<br><span class="hint">BTE: sang <strong>Bước 3</strong> → Tạo PreDec share.</span>`
        : "";

    showResult(
      $("encrypt-result"),
      `✓ Đã mã hóa <strong>${data.files_encrypted}</strong> file<br>` +
        `<a href="${data.download_url}" target="_blank"><strong>⬇ Tải encrypted_batch.json</strong></a>` +
        bteNext
    );
  } catch (e) {
    showResult($("encrypt-result"), `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.textContent = "Mã hóa batch";
  }
});

// BE: PreDec thủ công
$("btn-predec-manual").addEventListener("click", async () => {
  const pkg = $("pkg-predec").files[0];
  const secret = $("secret-key-input").value.trim();
  if (!pkg) {
    showResult($("predec-result"), "Chọn encrypted_batch.json", false);
    return;
  }
  if (!secret) {
    showResult($("predec-result"), "Dán nội dung secret_key.json", false);
    return;
  }

  const fd = new FormData();
  fd.append("package", pkg);
  fd.append("secret_key", secret);

  try {
    const res = await fetch("/api/predec-manual", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "PreDec failed");

    $("sbk").value = data.sbk;
    showResult(
      $("predec-result"),
      `✓ sbk đã tạo — copy sang Bước 4.<br>` +
        `<code style="word-break:break-all;font-size:0.75rem">${data.sbk.slice(0, 60)}…</code>`
    );
  } catch (e) {
    showResult($("predec-result"), `✗ ${e.message}`, false);
  }
});

// BTE: PreDec shares (upload file hoặc session)
$("btn-bte-shares").addEventListener("click", async () => {
  const pkg = $("pkg-predec-bte").files[0];
  const secret = $("secret-key-bte").value.trim();
  const useManual = Boolean(pkg);

  if (useManual) {
    if (!secret) {
      showResult($("predec-result"), "Dán secret_key.json (BTE) khi upload encrypted_batch.json", false);
      return;
    }
  } else if (!sessionId || !encryptedDone) {
    showResult(
      $("predec-result"),
      "Upload encrypted_batch.json + secret_key, hoặc làm Enc (Bước 2) trên cùng session",
      false
    );
    return;
  }

  const btn = $("btn-bte-shares");
  btn.disabled = true;
  btn.textContent = "Đang tạo share…";

  try {
    let res;
    if (useManual) {
      const fd = new FormData();
      fd.append("package", pkg);
      fd.append("secret_key", secret);
      res = await fetch("/api/predec-bte-manual", { method: "POST", body: fd });
    } else {
      const fd = new FormData();
      fd.append("session_id", sessionId);
      res = await fetch("/api/predec", { method: "POST", body: fd });
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "PreDec failed");
    showBteSharesResult(data);
  } catch (e) {
    showResult($("predec-result"), `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.textContent = "Tạo PreDec share (tất cả party)";
  }
});

// BE: Dec thủ công
$("btn-decrypt-manual").addEventListener("click", async () => {
  const pkg = $("pkg-decrypt").files[0];
  const sbk = $("sbk-decrypt").value.trim();
  if (!pkg) {
    showResult($("decrypt-result"), "Upload encrypted_batch.json", false);
    return;
  }
  if (!sbk) {
    showResult($("decrypt-result"), "Dán sbk từ Bước 3", false);
    return;
  }

  const fd = new FormData();
  fd.append("package", pkg);
  fd.append("sbk", sbk);

  try {
    const res = await fetch("/api/decrypt-manual", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Decrypt failed");

    const list = data.files.map((f) => `${f.name} (${f.size} bytes)`).join("<br>");
    showResult(
      $("decrypt-result"),
      `✓ Giải mã thành công<br>${list}<br><br>` +
        `<a href="${data.download_url}" class="btn success" style="display:inline-block;text-decoration:none">⬇ Tải ZIP</a>`
    );
  } catch (e) {
    showResult($("decrypt-result"), `✗ ${e.message}`, false);
  }
});

// BTE: Dec với party đã chọn (upload file hoặc session)
$("btn-bte-decrypt").addEventListener("click", async () => {
  const pkg = $("pkg-decrypt-bte").files[0];
  const decInput = $("secret-key-bte-dec").value.trim();
  const secretFallback = $("secret-key-bte").value.trim();
  const useManualPkg = Boolean(pkg);
  const tNeed = setupT || parseInt($("t").value, 10) || 3;

  const manualLines = parseManualShareLines(decInput);
  const useManualShares = Boolean(manualLines && manualLines.length > 0);

  let picked = Array.from(document.querySelectorAll('input[name="bte-pick"]:checked')).map((el) =>
    parseInt(el.value, 10)
  );

  if (!useManualShares) {
    const secret = decInput || secretFallback;
    if (!picked.length && secret && isBteSecretJson(secret)) {
      renderBtePartyPickFromSecret(secret);
      picked = Array.from(document.querySelectorAll('input[name="bte-pick"]:checked')).map((el) =>
        parseInt(el.value, 10)
      );
    }
    if (!picked.length) {
      showResult(
        $("decrypt-result"),
        `✗ Tick ít nhất 1 party bên dưới, hoặc dán share thủ công (mỗi dòng: <code>party_id:share</code>).`,
        false
      );
      return;
    }
  }

  if (useManualShares) {
    if (!useManualPkg && !sessionId) {
      showResult(
        $("decrypt-result"),
        "Upload encrypted_batch.json hoặc dùng session còn hiệu lực",
        false
      );
      return;
    }
  } else if (useManualPkg) {
    const secret = isBteSecretJson(decInput) ? decInput : secretFallback;
    if (!secret) {
      showResult(
        $("decrypt-result"),
        "Dán secret_key.json (BTE) hoặc share thủ công khi upload encrypted_batch.json",
        false
      );
      return;
    }
  } else if (!sessionId) {
    showResult($("decrypt-result"), "Upload encrypted_batch.json hoặc dùng session còn hiệu lực", false);
    return;
  }

  const btn = $("btn-bte-decrypt");
  btn.disabled = true;
  btn.textContent = "Đang giải mã…";

  try {
    let res;
    let modeLabel;
    if (useManualShares) {
      modeLabel = `share thủ công (${manualLines.length} dòng)`;
      if (useManualPkg) {
        const fd = new FormData();
        fd.append("package", pkg);
        fd.append("manual_shares", decInput);
        res = await fetch("/api/decrypt-bte-manual", { method: "POST", body: fd });
      } else {
        const fd = new FormData();
        fd.append("session_id", sessionId);
        fd.append("shares", decInput);
        res = await fetch("/api/decrypt", { method: "POST", body: fd });
      }
    } else if (useManualPkg) {
      const secret = isBteSecretJson(decInput) ? decInput : secretFallback;
      modeLabel = `party ${picked.join(", ")}`;
      const fd = new FormData();
      fd.append("package", pkg);
      fd.append("secret_key", secret);
      fd.append("party_ids", picked.join(","));
      res = await fetch("/api/decrypt-bte-manual", { method: "POST", body: fd });
    } else {
      modeLabel = `party ${picked.join(", ")}`;
      const fd = new FormData();
      fd.append("session_id", sessionId);
      fd.append("party_ids", picked.join(","));
      res = await fetch("/api/decrypt", { method: "POST", body: fd });
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Decrypt failed");

    const list = data.files.map((f) => `${f.name} (${f.size} bytes)`).join("<br>");
    showResult(
      $("decrypt-result"),
      `✓ BTE giải mã thành công (<strong>${modeLabel}</strong>, t=${tNeed})<br>` +
        `${list}<br><br>` +
        `<a href="${data.download_url}" class="btn success" style="display:inline-block;text-decoration:none">⬇ Tải ZIP</a>`
    );
  } catch (e) {
    showResult($("decrypt-result"), `✗ ${e.message}`, false);
  } finally {
    btn.disabled = false;
    btn.textContent = "Ghép share & giải mã ZIP";
  }
});

initShareModal();

updateFlowPanels();
updateFilesHint();
