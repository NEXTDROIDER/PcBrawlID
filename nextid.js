/* NextID SDK — universal account client */
(function (root) {
  "use strict";
  const API = (root.NextIDConfig && root.NextIDConfig.apiBase) ||
    "https://pcbrawlid.onrender.com";
  const STORAGE_KEY = "nextid.session";
  function readSession() {
    try { return JSON.parse(sessionStorage.getItem(STORAGE_KEY) || "null"); }
    catch (_) { return null; }
  }
  function saveSession(session) {
    if (session && session.token) sessionStorage.setItem(STORAGE_KEY, JSON.stringify(session));
    else sessionStorage.removeItem(STORAGE_KEY);
  }
  async function request(path, options) {
    const session = readSession();
    const headers = Object.assign({"Content-Type":"application/json"}, options && options.headers || {});
    if (session && session.token) headers.Authorization = "Bearer " + session.token;
    const response = await fetch(API.replace(/\/$/, "") + path, Object.assign({headers}, options || {}));
    let data = {};
    try { data = await response.json(); } catch (_) {}
    if (!response.ok) throw new Error(data.error || ("NextID API error " + response.status));
    return data;
  }
  const NextID = {
    apiBase: API,
    async register(username, password) {
      const data = await request("/api/register", {method:"POST", body:JSON.stringify({username,password})});
      saveSession({token:data.token,user:data.user});
      return data.user;
    },
    async login(username, password) {
      const data = await request("/api/login", {method:"POST", body:JSON.stringify({username,password})});
      saveSession({token:data.token,user:data.user});
      return data.user;
    },
    async me() {
      const data = await request("/api/me", {method:"GET"});
      return data.user;
    },
    async logout() {
      try { await request("/api/logout", {method:"POST", body:"{}"}); }
      finally { saveSession(null); }
      return true;
    },
    isSignedIn() { return !!(readSession() && readSession().token); },
    getSession() { return readSession(); },
    clearSession() { saveSession(null); },
    request
  };
  root.NextID = NextID;
})(typeof window !== "undefined" ? window : globalThis);
