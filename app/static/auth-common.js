/** Auth helpers — dùng chung login + app */
window.clearAuthSession = function clearAuthSession() {
  try {
    localStorage.removeItem("auth_token");
    localStorage.removeItem("auth_user");
  } catch {
    /* ignore */
  }
};

window.logoutAndGoLogin = function logoutAndGoLogin(e) {
  if (e && e.preventDefault) e.preventDefault();
  window.clearAuthSession();
  window.location.replace("/login?switch=1");
};

window.formatApiError = function formatApiError(detail, fallback) {
  if (!detail) return fallback || "Có lỗi xảy ra";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const labels = { username: "Username", email: "Email", password: "Mật khẩu" };
    return detail
      .map((err) => {
        const field = err.loc && err.loc[err.loc.length - 1];
        const name = labels[field] || field || "Dữ liệu";
        return `${name}: ${err.msg}`;
      })
      .join(" · ");
  }
  return fallback || "Có lỗi xảy ra";
};

window.parseApiResponse = async function parseApiResponse(res) {
  let data = {};
  try {
    data = await res.json();
  } catch {
    /* ignore */
  }
  if (!res.ok) {
    throw new Error(window.formatApiError(data.detail, `Lỗi ${res.status}`));
  }
  return data;
};

window.saveAuthSession = function saveAuthSession(token, user) {
  window.clearAuthSession();
  localStorage.setItem("auth_token", token);
  localStorage.setItem("auth_user", JSON.stringify(user));
  window.location.replace("/app");
};

window.apiLogin = async function apiLogin(username, password) {
  const res = await fetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  const data = await window.parseApiResponse(res);
  window.saveAuthSession(data.access_token, data.user);
};

window.apiRegister = async function apiRegister(username, email, password) {
  const res = await fetch("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, email, password }),
  });
  const data = await window.parseApiResponse(res);
  window.saveAuthSession(data.access_token, data.user);
};
