// base url of your backend
const BASE_URL = "http://localhost:8080";

const sessionKey = "security-agent.jwt";
const el = id => document.getElementById(id);
let session;
let timer;
let expiryTimer;
let registering = false;
let blocked = [];

function setAuthMode(createAccount) {
    registering = createAccount;
    el("authHeading").textContent = createAccount ? "Create an account" : "Log in to Dashboard";
    el("authSubmit").textContent = createAccount ? "Create account" : "Log in";
    el("authSwitch").textContent = createAccount ? "Back to login" : "Create account";
    el("password").autocomplete = createAccount ? "new-password" : "current-password";
    el("password").value = "";
    el("loginError").textContent = "";
}

el("authSwitch").addEventListener("click", () => setAuthMode(!registering));
el("authForm").addEventListener("submit", async event => {
    event.preventDefault();
    if (el("authSubmit").disabled) return;
    el("authSubmit").disabled = el("authSwitch").disabled = true;
    el("loginError").textContent = "";
    try {
        const response = await fetch(BASE_URL + (registering ? "/auth/register" : "/auth/login"), {
            method: "POST",
            headers: {"Content-Type": "application/json", Accept: "application/json"},
            body: JSON.stringify({username: el("username").value, password: el("password").value})
        });
        if (!response.ok) {
            const messages = {400: "Check your username and password.", 401: "Invalid username or password.",
                409: "That username is already in use.", 415: "This request requires JSON."};
            el("loginError").textContent = messages[response.status] || "Request failed (HTTP " + response.status + ").";
            return;
        }
        if (registering) {
            setAuthMode(false);
            el("loginError").textContent = "Account created. Log in with your password.";
            el("password").focus();
            return;
        }
        const {token} = await response.json();
        if (!token) throw new Error("Login response contained no token.");
        openDashboard(token);
    } catch (error) {
        el("loginError").textContent = "Could not complete request. " + error.message;
    } finally {
        el("authSubmit").disabled = el("authSwitch").disabled = false;
    }
});

function openDashboard(token) {
    let expiresAt;
    try {
        const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
        expiresAt = JSON.parse(atob(payload)).exp * 1000;
    } catch {
        logout("Invalid session. Log in again.");
        return;
    }
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
        logout("Session expired. Log in again.");
        return;
    }
    sessionStorage.setItem(sessionKey, token);
    session = {token, expiresAt};
    el("password").value = "";
    clearTimeout(expiryTimer);
    expiryTimer = setTimeout(checkExpiry, expiresAt - Date.now());
    el("loginContainer").style.display = "none";
    el("dashboard").style.display = "block";
    clearInterval(timer);
    loadStats();
    loadLogs();
    timer = setInterval(() => { loadStats(); loadLogs(); }, 30000);
}

function checkExpiry() {
    if (session && Date.now() >= session.expiresAt) logout("Session expired. Log in again.");
}

window.addEventListener("pageshow", checkExpiry);
document.addEventListener("visibilitychange", checkExpiry);

function logout(message = "") {
    session = null;
    clearTimeout(expiryTimer);
    clearInterval(timer);
    sessionStorage.removeItem(sessionKey);
    blocked = [];
    el("logsBody").replaceChildren();
    el("noLogs").style.display = "none";
    for (const id of ["logsError", "statsError"]) el(id).textContent = "";
    for (const id of ["totalAttacks", "sqlCount", "xssCount", "rateLimitCount", "otherCount"]) el(id).textContent = "–";
    el("loginContainer").style.display = "flex";
    el("dashboard").style.display = "none";
    el("loginError").textContent = message;
}

async function request(path, active, method = "GET") {
    const response = await fetch(BASE_URL + path, {
        method,
        headers: {Accept: "application/json", Authorization: "Bearer " + active.token}
    });
    if (response.status === 401 && session === active) logout("Session rejected. Sign in again.");
    if (!response.ok) throw new Error("HTTP " + response.status);
    return response;
}

async function loadStats() {
    const active = session;
    if (!active) return;
    try {
        const stats = await (await request("/threat/stats", active)).json();
        if (active !== session) return;
        const sql = stats.attacksByType.SQL_INJECTION || 0;
        const xss = stats.attacksByType.XSS_ATTACK || 0;
        const rateLimits = stats.attacksByType.RATE_LIMIT_EXCEEDED || 0;
        el("rateLimitCount").textContent = rateLimits;
        el("sqlCount").textContent = sql;
        el("xssCount").textContent = xss;
        el("totalAttacks").textContent = stats.totalAttacks;
        el("otherCount").textContent = stats.totalAttacks - sql - xss - rateLimits;
        el("statsError").textContent = "";
    } catch (error) {
        if (active === session) el("statsError").textContent = "Could not refresh statistics. " + error.message;
    }
}

async function loadLogs() {
    const active = session;
    if (!active) return;
    try {
        const rows = await (await request("/threat/logs", active)).json();
        if (active !== session) return;
        blocked = rows;
        el("logsError").textContent = "";
        filterLogs();
    } catch (error) {
        if (active !== session) return;
        el("noLogs").style.display = "none";
        el("logsError").textContent = "Could not load blocked requests. " + error.message;
    }
}

function filterLogs() {
    const body = el("logsBody");
    body.replaceChildren();
    const selected = el("filterType").value;
    const rows = [...blocked].sort((a, b) => b.timestamp.localeCompare(a.timestamp));
    for (const log of rows) {
        if (selected !== "all" && log.attackType !== selected) continue;
        const row = body.insertRow();
        const time = new Date(log.timestamp).toLocaleString();
        for (const field of [log.id, log.ipAddress, log.endpoint, log.attackType, time]) {
            row.insertCell().textContent = field;
        }
        const button = document.createElement("button");
        button.className = "delete-btn";
        button.textContent = "Delete";
        button.onclick = () => deleteLog(log.id);
        row.insertCell().appendChild(button);
    }
    el("noLogs").style.display = body.rows.length || el("logsError").textContent ? "none" : "block";
}

async function deleteLog(id) {
    if (!session || !confirm("Delete this blocked request record?")) return;
    const active = session;
    try {
        await request("/threat/logs/" + id, active, "DELETE");
        if (active === session) { loadLogs(); loadStats(); }
    } catch (error) {
        if (active === session) el("logsError").textContent = "Could not delete record. " + error.message;
    }
}

const savedToken = sessionStorage.getItem(sessionKey);
if (savedToken) openDashboard(savedToken);
