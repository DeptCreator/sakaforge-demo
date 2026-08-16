// Shared API helper for the AcmeDocs UI (vanilla, no framework).
window.TOKEN_KEY = 's4_token';
window.api = async function api(method, url, body) {
  const headers = { 'Content-Type': 'application/json' };
  const token = localStorage.getItem(window.TOKEN_KEY);
  if (token) headers['Authorization'] = 'Bearer ' + token;
  const res = await fetch(url, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return res;
};
window.logout = function logout() {
  localStorage.removeItem(window.TOKEN_KEY);
  window.location.href = '/login.html';
};
window.requireAuth = async function requireAuth() {
  const res = await window.api('GET', '/api/users/me');
  if (res.status === 401) {
    window.location.href = '/login.html';
    return null;
  }
  return res.json();
};
