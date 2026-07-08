/** Validation key + giải mã delivery (RSA-OAEP + AES-GCM) — chỉ trên client */
const VK_STORAGE = "validator_private_key_pem";

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToArrayBuffer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  return b64ToBytes(b64).buffer;
}

async function importPrivateKeyPem(pem) {
  return crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(pem),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"]
  );
}

async function unsealDelivery(privatePem, envelopeJson) {
  const envelope = typeof envelopeJson === "string" ? JSON.parse(envelopeJson) : envelopeJson;
  const privateKey = await importPrivateKeyPem(privatePem);
  const wrappedKey = b64ToBytes(envelope.wrapped_key);
  const aesKeyRaw = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, wrappedKey);
  const aesKey = await crypto.subtle.importKey("raw", aesKeyRaw, "AES-GCM", false, ["decrypt"]);
  const nonce = b64ToBytes(envelope.nonce);
  const ciphertext = b64ToBytes(envelope.ciphertext);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, aesKey, ciphertext);
  return JSON.parse(new TextDecoder().decode(plain));
}

function getStoredValidatorPrivateKey() {
  try {
    return localStorage.getItem(VK_STORAGE);
  } catch {
    return null;
  }
}

function storeValidatorPrivateKey(pem) {
  localStorage.setItem(VK_STORAGE, pem);
}

function clearStoredValidatorPrivateKey() {
  try {
    localStorage.removeItem(VK_STORAGE);
  } catch {
    /* ignore */
  }
}

async function readApiJson(res, fallback) {
  let data = {};
  try {
    data = await res.json();
  } catch {
    /* ignore */
  }
  if (!res.ok) {
    const detail = data.detail;
    const message =
      typeof detail === "string"
        ? detail
        : detail?.message || detail?.error || fallback || `Lỗi ${res.status}`;
    throw new Error(message);
  }
  return data;
}

async function ensureValidatorPrivateKey(apiFetch) {
  let pem = getStoredValidatorPrivateKey();
  if (pem) return pem;
  const res = await apiFetch("/api/keys/validation/demo-private");
  const data = await readApiJson(
    res,
    "Chưa có validation private key — đăng ký public key trước"
  );
  pem = data.private_key_pem;
  storeValidatorPrivateKey(pem);
  return pem;
}

async function approveRequestWithDelivery(apiFetch, requestId, sessionId) {
  let privatePem = await ensureValidatorPrivateKey(apiFetch);
  const listRes = await apiFetch("/api/keys/deliveries");
  const listData = await readApiJson(listRes, "Không tải được share delivery");
  const deliveryMeta = (listData.deliveries || []).find(
    (d) => d.request_id === requestId || (!d.request_id && d.session_id === sessionId)
  );
  if (!deliveryMeta) throw new Error("Chưa có share delivery cho session này — nhờ admin cấp phát");
  const detRes = await apiFetch(`/api/keys/deliveries/${deliveryMeta.id}`);
  const detData = await readApiJson(detRes, "Không tải được nội dung share delivery");
  let partyKey;
  try {
    partyKey = await unsealDelivery(privatePem, detData.delivery.encrypted_payload);
  } catch (err) {
    clearStoredValidatorPrivateKey();
    try {
      privatePem = await ensureValidatorPrivateKey(apiFetch);
      partyKey = await unsealDelivery(privatePem, detData.delivery.encrypted_payload);
    } catch {
      throw new Error(
        "Không giải mã được share delivery — validation private key không khớp public key đã đăng ký. Hãy đăng nhập Admin cấp lại share cho Validator."
      );
    }
  }
  const res = await apiFetch(`/api/requests/${requestId}/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ party_key_json: JSON.stringify(partyKey) }),
  });
  return res;
}

window.validatorKeys = {
  ensureValidatorPrivateKey,
  approveRequestWithDelivery,
  getStoredValidatorPrivateKey,
  storeValidatorPrivateKey,
  clearStoredValidatorPrivateKey,
};
