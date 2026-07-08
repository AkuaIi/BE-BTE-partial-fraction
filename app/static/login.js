function $(id) {
  return document.getElementById(id);
}

function setAuthMsg(msg, ok) {
  const el = $("auth-msg");
  if (!el) return;
  el.textContent = msg || "";
  el.className = "auth-msg " + (msg ? (ok ? "ok" : "err") : "");
}

function setBusy(busy) {
  document.querySelectorAll(".auth-tab, #btn-login-submit, #btn-register-submit").forEach((b) => {
    b.disabled = busy;
  });
}

function switchAuthTab(tab) {
  const isLogin = tab === "login";
  document.querySelectorAll(".auth-tab").forEach((btn) => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  const loginPanel = $("panel-login");
  const regPanel = $("panel-register");
  if (loginPanel) {
    loginPanel.classList.toggle("hidden", !isLogin);
    loginPanel.hidden = !isLogin;
  }
  if (regPanel) {
    regPanel.classList.toggle("hidden", isLogin);
    regPanel.hidden = isLogin;
  }
  setAuthMsg("");
}

async function doLogin(username, password) {
  const user = (username || "").trim();
  if (!user || !password) {
    setAuthMsg("Nhập đủ tài khoản và mật khẩu", false);
    return;
  }
  setBusy(true);
  setAuthMsg("Đang đăng nhập…", true);
  try {
    window.clearAuthSession();
    await window.apiLogin(user, password);
  } catch (e) {
    setAuthMsg(e.message || "Đăng nhập thất bại", false);
    setBusy(false);
  }
}

async function doRegister() {
  const username = ($("reg-username")?.value || "").trim();
  const email = ($("reg-email")?.value || "").trim();
  const password = $("reg-password")?.value || "";
  const password2 = $("reg-password2")?.value || "";

  if (!username || !email || !password || !password2) {
    setAuthMsg("Điền đủ các trường đăng ký", false);
    return;
  }
  if (username.length < 3) {
    setAuthMsg("Tài khoản tối thiểu 3 ký tự", false);
    return;
  }
  if (password.length < 6) {
    setAuthMsg("Mật khẩu tối thiểu 6 ký tự", false);
    return;
  }
  if (password !== password2) {
    setAuthMsg("Mật khẩu nhập lại không khớp", false);
    return;
  }

  setBusy(true);
  setAuthMsg("Đang đăng ký…", true);
  try {
    window.clearAuthSession();
    await window.apiRegister(username, email, password);
  } catch (e) {
    setAuthMsg(e.message || "Đăng ký thất bại", false);
    setBusy(false);
  }
}

function bindLoginPage() {
  document.querySelectorAll(".auth-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchAuthTab(btn.dataset.tab));
  });

  $("form-login")?.addEventListener("submit", (e) => {
    e.preventDefault();
    doLogin($("login-username")?.value, $("login-password")?.value);
  });

  $("form-register")?.addEventListener("submit", (e) => {
    e.preventDefault();
    doRegister();
  });

  $("btn-continue-session")?.addEventListener("click", () => {
    window.location.href = "/app";
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("switch") === "1") {
    window.clearAuthSession();
    switchAuthTab("login");
  }

  const token = localStorage.getItem("auth_token");
  if (!token) {
    switchAuthTab("login");
    return;
  }

  fetch("/api/auth/me", { headers: { Authorization: "Bearer " + token } })
    .then((r) => (r.ok ? r.json() : Promise.reject()))
    .then((user) => {
      $("already-logged")?.classList.remove("hidden");
      $("logged-as-name").textContent = user.username;
      $("logged-as-role").textContent = user.role;
      setAuthMsg("Đã đăng nhập — tiếp tục hoặc đăng xuất để đổi tài khoản", true);
    })
    .catch(() => window.clearAuthSession());
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bindLoginPage);
} else {
  bindLoginPage();
}
