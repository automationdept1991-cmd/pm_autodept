// RouteWalk API — Cloudflare Worker
// Secrets/Variables required (Settings > Variables and Secrets):
//   GITHUB_TOKEN   (Secret) GitHub token with "gist" scope
//   GIST_ID        (Text)   ID of a secret gist that has a file named users.json
//   SESSION_SECRET (Secret) long random string (32+ chars) used to sign sessions
//   REGISTER_CODE  (Secret, optional) invite code required to register (admin = first user, exempt)
//   DB             (D1 binding) database "routewalk-db" — Settings > Bindings > D1 database, variable name DB
//   ALLOWED_ORIGIN (Text, optional) e.g. https://your-site.pages.dev  (default: *)

const enc = new TextEncoder();
const ITER = 100000; // Workers PBKDF2 maximum
const TTL = 12 * 3600; // session seconds

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64u = (s) => s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rnd = (n) => b64(crypto.getRandomValues(new Uint8Array(n)));

async function derive(pw, salt, iter) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(salt), iterations: iter, hash: "SHA-256" }, k, 256));
}
function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function hmac(secret, data) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(b64(await crypto.subtle.sign("HMAC", k, enc.encode(data))));
}
async function signToken(env, payload) {
  const body = b64u(btoa(unescape(encodeURIComponent(JSON.stringify(payload)))));
  return body + "." + (await hmac(env.SESSION_SECRET, body));
}
async function verifyToken(env, token) {
  const [body, sig] = (token || "").split(".");
  if (!body || !sig || !same(sig, await hmac(env.SESSION_SECRET, body))) return null;
  try {
    const p = JSON.parse(decodeURIComponent(escape(atob(body.replace(/-/g, "+").replace(/_/g, "/")))));
    return p.exp > Date.now() / 1000 ? p : null;
  } catch { return null; }
}

// ---- Gist helpers ----
async function gh(env, method, body) {
  const r = await fetch("https://api.github.com/gists/" + env.GIST_ID, {
    method,
    headers: { Accept: "application/vnd.github+json", Authorization: "Bearer " + env.GITHUB_TOKEN, "User-Agent": "routewalk-worker", "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) throw new Error("gist " + r.status);
  return r.json();
}
async function readJson(g, name, fb) {
  const f = g.files && g.files[name];
  if (!f) return fb;
  let t = f.content;
  if (f.truncated || t == null) t = await (await fetch(f.raw_url, { headers: { "User-Agent": "routewalk-worker" } })).text();
  try { return JSON.parse(t); } catch { return fb; }
}

// ---- HTTP helpers ----
const cors = (env) => ({
  "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Vary": "Origin",
});
const json = (env, data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...cors(env) } });
const fail = (env, msg, status = 400) => json(env, { error: msg }, status);

// ---- Equipment API (Cloudflare D1: binding name "DB") ----
const KINDS = { PM: 48, LVDT: 29, CCB: 48 }; // ชนิดอุปกรณ์ -> จำนวนโซนสูงสุด
const OUT_TO = ["สำรอง", "ส่งซ่อม", "เสีย"];
const PDM_STATUSES = ["ใช้งาน", "สำรอง", "ส่งซ่อม", "เสีย"];
const pdmDateOrNull = (v) => { if (v == null || v === "") return null; if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) bad("รูปแบบวันที่ต้องเป็น YYYY-MM-DD"); return v; };
const todayBkk = () => new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10);
const bad = (m, s = 400) => { const e = Object.assign(new Error(m), { status: s }); throw e; };
const numOrNull = (v) => { if (v === "" || v == null || (typeof v === "string" && ["-", "–", "—"].includes(v.trim()))) return null; const n = Number(v); if (!Number.isFinite(n)) bad("ตัวเลขไม่ถูกต้อง"); return n; };
const dateOr = (d) => (/^\d{4}-\d{2}-\d{2}$/.test(d || "") ? d : todayBkk());
const textOr = (t, n = 200) => String(t || "").trim().slice(0, n) || null;
function zoneOf(kind, v) {
  const z = numOrNull(v);
  if (z == null) return null;
  if (!Number.isInteger(z) || z < 1 || z > KINDS[kind]) bad("โซนต้องเป็นเลข 1–" + KINDS[kind]);
  return z;
}

let schemaReady = null;
function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = env.DB.batch([
      env.DB.prepare("CREATE TABLE IF NOT EXISTS devices (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, serial TEXT NOT NULL, status TEXT NOT NULL, zone INTEGER, note TEXT, created_by TEXT, created_at TEXT, UNIQUE(kind, serial))"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL, kind TEXT NOT NULL, type TEXT NOT NULL, zone_from INTEGER, zone_to INTEGER, amp REAL, ts TEXT NOT NULL, by_user TEXT, note TEXT, created_at TEXT)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_events_device ON events(device_id)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS pdm_devices (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT NOT NULL, machine_name TEXT NOT NULL, status TEXT NOT NULL, area TEXT, spec TEXT, photo TEXT, installed_date TEXT, removed_date TEXT, created_by TEXT, created_at TEXT, updated_at TEXT)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS pdm_repairs (id INTEGER PRIMARY KEY AUTOINCREMENT, pdm_id INTEGER NOT NULL, repair_date TEXT NOT NULL, detail TEXT NOT NULL, by_user TEXT, created_at TEXT)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_pdm_repairs ON pdm_repairs(pdm_id)"),
      env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_pdm_tag ON pdm_devices(tag COLLATE NOCASE)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS spare_parts (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, part_no TEXT DEFAULT '', qty INTEGER NOT NULL DEFAULT 0, unit TEXT DEFAULT '', location TEXT DEFAULT '', note TEXT DEFAULT '', photo TEXT DEFAULT '', created_at TEXT, updated_at TEXT)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_spare_name ON spare_parts(name COLLATE NOCASE)"),
      env.DB.prepare("CREATE TABLE IF NOT EXISTS eq_headers (kind TEXT PRIMARY KEY, photo TEXT DEFAULT '', updated_by TEXT, updated_at TEXT)"),
    ]).then(async () => {
      for (const sql of ["ALTER TABLE devices ADD COLUMN link_pm_id INTEGER", "ALTER TABLE devices ADD COLUMN link_pm_serial TEXT", "ALTER TABLE devices ADD COLUMN photo TEXT DEFAULT ''"]) {
        try { await env.DB.prepare(sql).run(); } catch (e) { if (!/duplicate column/i.test(String(e.message))) throw e; }
      }
    }).catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

const EV_SQL = "INSERT INTO events (device_id, kind, type, zone_from, zone_to, amp, ts, by_user, note, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)";
const evStmt = (env, d, type, zf, zt, amp, ts, by, note) =>
  env.DB.prepare(EV_SQL).bind(d.id, d.kind, type, zf, zt, amp, ts, by, note, new Date().toISOString());
const setStmt = (env, id, status, zone) =>
  env.DB.prepare("UPDATE devices SET status = ?, zone = ? WHERE id = ?").bind(status, zone, id);
async function getDevice(env, id) {
  const d = await env.DB.prepare("SELECT * FROM devices WHERE id = ?").bind(Number(id)).first();
  return d || bad("ไม่พบอุปกรณ์", 404);
}
async function getPdm(env, id) {
  const d = await env.DB.prepare("SELECT * FROM pdm_devices WHERE id = ?").bind(Number(id)).first();
  return d || bad("ไม่พบข้อมูล PDM", 404);
}
async function getPart(env, id) {
  const d = await env.DB.prepare("SELECT * FROM spare_parts WHERE id = ?").bind(Number(id) || 0).first();
  return d || bad("ไม่พบอะไหล่นี้ในระบบ", 404);
}

const LIST_SQL = `SELECT d.id, d.kind, d.serial, d.status, d.zone, d.note, d.link_pm_id, d.link_pm_serial, d.photo,
  (SELECT amp FROM events e WHERE e.device_id = d.id AND e.amp IS NOT NULL ORDER BY e.id DESC LIMIT 1) AS amp,
  (SELECT MAX(ts) FROM events e WHERE e.device_id = d.id AND e.type = 'รับเข้า') AS received,
  (SELECT MAX(ts) FROM events e WHERE e.device_id = d.id AND e.type = 'ส่งซ่อม') AS repair_sent,
  (SELECT MAX(ts) FROM events e WHERE e.device_id = d.id AND e.type = 'เปลี่ยนออก') AS removed,
  (SELECT MAX(ts) FROM events e WHERE e.device_id = d.id AND e.type = 'เปลี่ยนเข้า') AS installed,
  (SELECT serial FROM devices c WHERE c.kind = 'CCB' AND c.status = 'ใช้งาน' AND c.link_pm_id = d.id ORDER BY c.id DESC LIMIT 1) AS ccb_serial
  FROM devices d WHERE d.kind = ? ORDER BY d.serial`;

const PDM_LIST_SQL = `SELECT d.*, (SELECT COUNT(*) FROM pdm_repairs r WHERE r.pdm_id = d.id) AS repair_count,
  (SELECT MAX(repair_date) FROM pdm_repairs r WHERE r.pdm_id = d.id) AS last_repair_date,
  (SELECT detail FROM pdm_repairs r WHERE r.pdm_id = d.id ORDER BY repair_date DESC, id DESC LIMIT 1) AS last_repair_detail
  FROM pdm_devices d ORDER BY d.area, d.tag`;

async function handleApi(req, env, url, user) {
  if (!env.DB) return fail(env, "ยังไม่ได้ผูกฐานข้อมูล D1 (ตัวแปรชื่อ DB) กับ Worker", 500);
  try {
    await ensureSchema(env);
    const p = url.pathname, m = req.method;
    const body = (m === "POST" || m === "PUT") ? await req.json().catch(() => bad("ข้อมูลที่ส่งมาไม่ถูกต้อง")) : {};

    if (p === "/api/eq-headers" && m === "GET") {
      const r = await env.DB.prepare("SELECT kind, photo FROM eq_headers").all();
      const headers = {};
      (r.results || []).forEach((x) => { if (x.photo) headers[x.kind] = x.photo; });
      return json(env, { headers });
    }

    if (p === "/api/eq-header" && m === "PUT") {
      if (user.r !== "admin") bad("เฉพาะผู้ดูแล (admin) เท่านั้นที่เปลี่ยนรูปประจำแท็บได้", 403);
      const kind = body.kind;
      if (!KINDS[kind] && kind !== "PDM" && kind !== "PART") bad("ชนิดอุปกรณ์ไม่ถูกต้อง");
      const photo = textOr(body.photo, 3000000) || "";
      await env.DB.prepare("INSERT INTO eq_headers (kind, photo, updated_by, updated_at) VALUES (?,?,?,?) ON CONFLICT(kind) DO UPDATE SET photo = excluded.photo, updated_by = excluded.updated_by, updated_at = excluded.updated_at")
        .bind(kind, photo, user.u, new Date().toISOString()).run();
      return json(env, { ok: true });
    }

    if (p === "/api/devices" && m === "GET") {
      const kind = url.searchParams.get("kind");
      if (!KINDS[kind]) bad("ชนิดอุปกรณ์ไม่ถูกต้อง");
      const r = await env.DB.prepare(LIST_SQL).bind(kind).all();
      return json(env, { devices: r.results });
    }

    if (p === "/api/lookup" && m === "GET") {
      const code = textOr(url.searchParams.get("code"), 80);
      if (!code) bad("ไม่มีรหัสที่จะค้นหา");
      const kind = url.searchParams.get("kind");
      if (kind === "PDM") {
        const r = await env.DB.prepare("SELECT id, 'PDM' AS kind, tag AS serial, tag, machine_name, status, area FROM pdm_devices WHERE tag = ? COLLATE NOCASE").bind(code).all();
        return json(env, { matches: r.results });
      }
      if (kind && !KINDS[kind]) return json(env, { matches: [] });
      const devR = await env.DB.prepare("SELECT id, kind, serial, status, zone FROM devices WHERE serial = ? COLLATE NOCASE" + (kind ? " AND kind = ?" : ""))
        .bind(...(kind ? [code, kind] : [code])).all();
      const pdmR = kind ? { results: [] } : await env.DB.prepare("SELECT id, 'PDM' AS kind, tag AS serial, tag, machine_name, status, area FROM pdm_devices WHERE tag = ? COLLATE NOCASE").bind(code).all();
      return json(env, { matches: [...devR.results, ...pdmR.results] });
    }

    if (p === "/api/devices" && m === "POST") {
      const kind = body.kind;
      if (!KINDS[kind]) bad("ชนิดอุปกรณ์ไม่ถูกต้อง");
      const serial = textOr(body.serial, 40) || bad("กรุณาใส่ serial");
      const zone = zoneOf(kind, body.zone);
      const status = zone ? "ใช้งาน" : OUT_TO.includes(body.status) ? body.status : "สำรอง";
      const ts = dateOr(body.ts), amp = kind === "PM" ? numOrNull(body.amp) : null, note = textOr(body.note);
      const photo = textOr(body.photo, 3000000) || "";
      if (zone) {
        const occ = await env.DB.prepare("SELECT serial FROM devices WHERE kind = ? AND zone = ?").bind(kind, zone).first();
        if (occ) bad("โซน " + zone + " มี " + occ.serial + " ติดตั้งอยู่แล้ว", 409);
      }
      let r;
      try {
        r = await env.DB.prepare("INSERT INTO devices (kind, serial, status, zone, note, photo, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)")
          .bind(kind, serial, status, zone, note, photo, user.u, new Date().toISOString()).run();
      } catch (e) {
        if (/UNIQUE/i.test(String(e.message))) bad("serial นี้มีอยู่แล้วในระบบ", 409);
        throw e;
      }
      const d = { id: r.meta.last_row_id, kind };
      const type = zone ? "เปลี่ยนเข้า" : status === "สำรอง" ? "รับเข้า" : status;
      await evStmt(env, d, type, null, zone, amp, ts, user.u, note).run();
      return json(env, { ok: true, id: d.id });
    }

    if (p === "/api/devices" && m === "PUT") {
      const d = await getDevice(env, Number(body.id));
      const photo = textOr(body.photo, 3000000) || "";
      await env.DB.prepare("UPDATE devices SET photo = ? WHERE id = ?").bind(photo, d.id).run();
      return json(env, { ok: true });
    }

    if (p === "/api/devices" && m === "DELETE") {
      if (user.r !== "admin") bad("เฉพาะผู้ดูแล (admin) เท่านั้นที่ลบได้", 403);
      const id = Number(url.searchParams.get("id"));
      const dev = await getDevice(env, id);
      const delStmts = [
        env.DB.prepare("DELETE FROM events WHERE device_id = ?").bind(id),
        env.DB.prepare("DELETE FROM devices WHERE id = ?").bind(id),
      ];
      if (dev.kind === "PM") delStmts.push(env.DB.prepare("UPDATE devices SET status = 'สำรอง', link_pm_id = NULL, link_pm_serial = NULL WHERE kind = 'CCB' AND link_pm_id = ?").bind(id));
      await env.DB.batch(delStmts);
      return json(env, { ok: true });
    }

    if (p === "/api/events" && m === "GET") {
      const id = Number(url.searchParams.get("device_id"));
      if (!id) bad("ต้องระบุ device_id");
      const r = await env.DB.prepare("SELECT id, type, zone_from, zone_to, amp, ts, by_user, note FROM events WHERE device_id = ? ORDER BY ts DESC, id DESC LIMIT 200").bind(id).all();
      return json(env, { events: r.results });
    }

    if (p === "/api/events" && m === "POST") {
      const d = await getDevice(env, body.device_id);
      const ts = dateOr(body.ts), note = textOr(body.note), type = body.type, by = user.u;
      let status = d.status, zone = d.zone, amp = null;
      if (type === "รับเข้า") { status = "สำรอง"; zone = null; }
      else if (type === "ส่งซ่อม") { status = "ส่งซ่อม"; zone = null; }
      else if (type === "กลับจากซ่อม") { if (d.status !== "ส่งซ่อม") bad("อุปกรณ์นี้ไม่ได้อยู่ในสถานะส่งซ่อม"); status = "สำรอง"; zone = null; }
      else if (type === "เสีย") { status = "เสีย"; zone = null; }
      else if (type === "วัดค่า") { if (d.kind !== "PM") bad("บันทึกกระแสได้เฉพาะ Power module"); amp = numOrNull(body.amp); if (amp == null) bad("กรุณาใส่ค่ากระแส"); }
      else bad("ชนิดรายการไม่ถูกต้อง");
      const evStmts = [setStmt(env, d.id, status, zone), evStmt(env, d, type, d.zone, null, amp, ts, by, note)];
      if (d.kind === "CCB" && type !== "วัดค่า") evStmts.push(env.DB.prepare("UPDATE devices SET link_pm_id = NULL, link_pm_serial = NULL WHERE id = ?").bind(d.id));
      await env.DB.batch(evStmts);
      return json(env, { ok: true });
    }

    if (p === "/api/swap" && m === "POST") {
      const kind = body.kind;
      if (!KINDS[kind]) bad("ชนิดอุปกรณ์ไม่ถูกต้อง");
      const zone = zoneOf(kind, body.zone) || bad("กรุณาระบุโซน");
      const ts = dateOr(body.ts), note = textOr(body.note), by = user.u;
      const occ = await env.DB.prepare("SELECT * FROM devices WHERE kind = ? AND zone = ?").bind(kind, zone).first();
      const inD = body.in_id ? await getDevice(env, body.in_id) : null;
      if (!occ && !inD) bad("ไม่มีอะไรให้เปลี่ยน (โซนว่างและไม่ได้เลือกตัวที่ใส่เข้า)");
      if (inD) {
        if (inD.kind !== kind) bad("ชนิดอุปกรณ์ไม่ตรงกัน");
        if (inD.status !== "สำรอง") bad("ตัวที่ใส่เข้าต้องมีสถานะ สำรอง");
      }
      const outTo = OUT_TO.includes(body.out_to) ? body.out_to : "ส่งซ่อม";
      const amp = kind === "PM" ? numOrNull(body.amp) : null;
      const st = [];
      if (occ) st.push(setStmt(env, occ.id, outTo, null), evStmt(env, occ, "เปลี่ยนออก", zone, null, null, ts, by, note));
      if (inD) st.push(setStmt(env, inD.id, "ใช้งาน", zone), evStmt(env, inD, "เปลี่ยนเข้า", null, zone, amp, ts, by, note));
      await env.DB.batch(st);
      return json(env, { ok: true });
    }

    // ---- CCB <-> Power module link ----
    if (p === "/api/ccb-install" && m === "POST") {
      const ccb = await getDevice(env, body.id);
      if (ccb.kind !== "CCB") bad("อุปกรณ์นี้ไม่ใช่ CCB (Control board)");
      if (ccb.status !== "สำรอง") bad("CCB ที่จะติดตั้งต้องมีสถานะ สำรอง");
      const pm = await getDevice(env, body.pm_id);
      if (pm.kind !== "PM") bad("Power module ไม่ถูกต้อง");
      if (pm.status !== "ใช้งาน") bad("Power module นี้ยังไม่ได้ติดตั้งในโซน");
      const occ = await env.DB.prepare("SELECT serial FROM devices WHERE kind = 'CCB' AND status = 'ใช้งาน' AND link_pm_id = ?").bind(pm.id).first();
      if (occ) bad("Power module นี้มี " + occ.serial + " ติดตั้งอยู่แล้ว", 409);
      const ts = dateOr(body.ts);
      const noteTx = textOr(body.note) || "ติดตั้งใน " + pm.serial + " (โซน " + pm.zone + ")";
      await env.DB.batch([
        env.DB.prepare("UPDATE devices SET status = 'ใช้งาน', link_pm_id = ?, link_pm_serial = ? WHERE id = ?").bind(pm.id, pm.serial, ccb.id),
        evStmt(env, ccb, "เปลี่ยนเข้า", null, pm.zone, null, ts, user.u, noteTx),
      ]);
      return json(env, { ok: true });
    }

    if (p === "/api/ccb-remove" && m === "POST") {
      const ccb = await getDevice(env, body.id);
      if (ccb.kind !== "CCB") bad("อุปกรณ์นี้ไม่ใช่ CCB (Control board)");
      if (ccb.status !== "ใช้งาน" || !ccb.link_pm_id) bad("CCB นี้ไม่ได้ติดตั้งใน Power module ใด");
      const pm = await env.DB.prepare("SELECT serial, zone FROM devices WHERE id = ?").bind(ccb.link_pm_id).first();
      const ts = dateOr(body.ts);
      const noteTx = textOr(body.note) || "ถอดจาก " + (pm ? pm.serial : ccb.link_pm_serial);
      await env.DB.batch([
        env.DB.prepare("UPDATE devices SET status = 'สำรอง', zone = NULL, link_pm_id = NULL, link_pm_serial = NULL WHERE id = ?").bind(ccb.id),
        evStmt(env, ccb, "เปลี่ยนออก", pm ? pm.zone : null, null, null, ts, user.u, noteTx),
      ]);
      return json(env, { ok: true });
    }

    // ---- PDM data ----
    if (p === "/api/pdm" && m === "GET") {
      const r = await env.DB.prepare(PDM_LIST_SQL).all();
      return json(env, { pdm: r.results });
    }

    if (p === "/api/pdm" && m === "POST") {
      const tag = textOr(body.tag, 40) || bad("กรุณาใส่ Tag");
      const machine = textOr(body.machine_name, 120) || bad("กรุณาใส่ชื่อเครื่อง");
      const status = PDM_STATUSES.includes(body.status) ? body.status : "ใช้งาน";
      const photoRaw = String(body.photo || "").trim();
      if (photoRaw.length > 2000000) bad("รูป/เอกสารใหญ่เกินไป ใช้ลิงก์ URL แทน", 413);
      const area = textOr(body.area, 120), spec = textOr(body.spec, 1000), photo = photoRaw || null;
      const installed = pdmDateOrNull(body.installed_date), removed = pdmDateOrNull(body.removed_date);
      const dup = await env.DB.prepare("SELECT id FROM pdm_devices WHERE tag = ? COLLATE NOCASE").bind(tag).first();
      if (dup) bad("Tag นี้มีอยู่แล้วในระบบ PDM", 409);
      const now = new Date().toISOString();
      let r;
      try {
        r = await env.DB.prepare("INSERT INTO pdm_devices (tag, machine_name, status, area, spec, photo, installed_date, removed_date, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
          .bind(tag, machine, status, area, spec, photo, status === "ใช้งาน" && !installed ? todayBkk() : installed, removed, user.u, now, now).run();
      } catch (e) {
        if (/UNIQUE/i.test(String(e.message))) bad("Tag นี้มีอยู่แล้วในระบบ PDM", 409);
        throw e;
      }
      return json(env, { ok: true, id: r.meta.last_row_id });
    }

    if (p === "/api/pdm" && m === "PUT") {
      const old = await getPdm(env, body.id);
      const tag = textOr(body.tag, 40) || bad("กรุณาใส่ Tag");
      const machine = textOr(body.machine_name, 120) || bad("กรุณาใส่ชื่อเครื่อง");
      const status = PDM_STATUSES.includes(body.status) ? body.status : old.status;
      const photoRaw = String(body.photo || "").trim();
      if (photoRaw.length > 2000000) bad("รูป/เอกสารใหญ่เกินไป ใช้ลิงก์ URL แทน", 413);
      const area = textOr(body.area, 120), spec = textOr(body.spec, 1000), photo = photoRaw || null;
      let installed = pdmDateOrNull(body.installed_date), removed = pdmDateOrNull(body.removed_date);
      const dup = await env.DB.prepare("SELECT id FROM pdm_devices WHERE tag = ? COLLATE NOCASE AND id <> ?").bind(tag, old.id).first();
      if (dup) bad("Tag นี้มีอยู่แล้วในระบบ PDM", 409);
      if (status === "ใช้งาน" && !installed) installed = todayBkk();
      if (status !== "ใช้งาน" && old.status === "ใช้งาน" && !removed) removed = todayBkk();
      await env.DB.prepare("UPDATE pdm_devices SET tag = ?, machine_name = ?, status = ?, area = ?, spec = ?, photo = ?, installed_date = ?, removed_date = ?, updated_at = ? WHERE id = ?")
        .bind(tag, machine, status, area, spec, photo, installed, removed, new Date().toISOString(), old.id).run();
      return json(env, { ok: true });
    }

    if (p === "/api/pdm" && m === "DELETE") {
      if (user.r !== "admin") bad("เฉพาะผู้ดูแล (admin) เท่านั้นที่ลบได้", 403);
      const id = Number(url.searchParams.get("id"));
      await getPdm(env, id);
      await env.DB.batch([
        env.DB.prepare("DELETE FROM pdm_repairs WHERE pdm_id = ?").bind(id),
        env.DB.prepare("DELETE FROM pdm_devices WHERE id = ?").bind(id),
      ]);
      return json(env, { ok: true });
    }

    if (p === "/api/pdm-repairs" && m === "GET") {
      const id = Number(url.searchParams.get("pdm_id"));
      if (!id) bad("ต้องระบุ pdm_id");
      await getPdm(env, id);
      const r = await env.DB.prepare("SELECT id, repair_date, detail, by_user, created_at FROM pdm_repairs WHERE pdm_id = ? ORDER BY repair_date DESC, id DESC LIMIT 200").bind(id).all();
      return json(env, { repairs: r.results });
    }

    if (p === "/api/pdm-repairs" && m === "POST") {
      const d = await getPdm(env, body.pdm_id);
      const detail = textOr(body.detail, 1000) || bad("กรุณาใส่รายละเอียดการซ่อม");
      const repairDate = pdmDateOrNull(body.repair_date) || todayBkk();
      await env.DB.prepare("INSERT INTO pdm_repairs (pdm_id, repair_date, detail, by_user, created_at) VALUES (?,?,?,?,?)")
        .bind(d.id, repairDate, detail, user.u, new Date().toISOString()).run();
      return json(env, { ok: true });
    }

    // ---- General spare parts (user-defined names) ----
    if (p === "/api/spare-parts" && m === "GET") {
      const r = await env.DB.prepare("SELECT id, name, part_no, qty, unit, location, note, photo, created_at, updated_at FROM spare_parts ORDER BY name COLLATE NOCASE, id").all();
      return json(env, { parts: r.results });
    }
    if (p === "/api/spare-parts" && m === "POST") {
      const name = textOr(body.name, 120) || bad("กรุณาใส่ชื่ออะไหล่");
      let qty = 0;
      if (body.qty !== undefined && body.qty !== "" && body.qty !== null) { const n = numOrNull(body.qty); if (n == null || !Number.isInteger(n) || n < 0) bad("จำนวนคงเหลือต้องเป็นเลขจำนวนเต็มตั้งแต่ 0 ขึ้นไป"); qty = n; }
      const ts = todayBkk();
      const r = await env.DB.prepare("INSERT INTO spare_parts (name, part_no, qty, unit, location, note, photo, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)")
        .bind(name, textOr(body.part_no, 80) || "", qty, textOr(body.unit, 40) || "", textOr(body.location, 120) || "", textOr(body.note, 500) || "", textOr(body.photo, 3000000) || "", ts, ts).run();
      return json(env, { ok: true, id: r.meta.last_row_id });
    }
    if (p === "/api/spare-parts" && m === "PUT") {
      const d = await getPart(env, body.id);
      const sets = [], vals = [];
      if (body.name !== undefined) { const v = textOr(body.name, 120); if (!v) bad("กรุณาใส่ชื่ออะไหล่"); sets.push("name = ?"); vals.push(v); }
      if (body.qty !== undefined) { const n = numOrNull(body.qty); if (n == null || !Number.isInteger(n) || n < 0) bad("จำนวนคงเหลือต้องเป็นเลขจำนวนเต็มตั้งแต่ 0 ขึ้นไป"); sets.push("qty = ?"); vals.push(n); }
      for (const [f, mx] of [["part_no", 80], ["unit", 40], ["location", 120], ["note", 500], ["photo", 3000000]]) {
        if (body[f] !== undefined) { sets.push(f + " = ?"); vals.push(textOr(body[f], mx) || ""); }
      }
      if (!sets.length) bad("ไม่มีข้อมูลที่จะบันทึก");
      sets.push("updated_at = ?"); vals.push(todayBkk(), d.id);
      await env.DB.prepare(`UPDATE spare_parts SET ${sets.join(", ")} WHERE id = ?`).bind(...vals).run();
      return json(env, { ok: true });
    }
    if (p === "/api/spare-parts" && m === "DELETE") {
      if (user.r !== "admin") bad("เฉพาะผู้ดูแล (admin) เท่านั้นที่ลบได้", 403);
      const d = await getPart(env, Number(url.searchParams.get("id")));
      await env.DB.prepare("DELETE FROM spare_parts WHERE id = ?").bind(d.id).run();
      return json(env, { ok: true });
    }

    return fail(env, "Not found", 404);
  } catch (e) {
    if (e.status) return fail(env, e.message, e.status);
    throw e;
  }
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { headers: cors(env) });
    const url = new URL(req.url);
    try {
      if (!env.GITHUB_TOKEN || !env.GIST_ID || !env.SESSION_SECRET) return fail(env, "Worker ยังตั้งค่าไม่ครบ (GITHUB_TOKEN / GIST_ID / SESSION_SECRET)", 500);

      if (url.pathname === "/health") {
        const g = await gh(env, "GET");
        const db = await readJson(g, "users.json", { users: [] });
        return json(env, { ok: true, users: db.users.length, needCode: !!env.REGISTER_CODE && db.users.length > 0, db: !!env.DB });
      }

      if (url.pathname === "/register" && req.method === "POST") {
        const { username, name, password, code } = await req.json();
        const u = String(username || "").trim().toLowerCase(), n = String(name || "").trim().slice(0, 40);
        if (!/^[a-z0-9._]{3,20}$/.test(u)) return fail(env, "ชื่อผู้ใช้ต้องเป็น a-z 0-9 . _ ยาว 3–20 ตัว");
        if (!n) return fail(env, "กรุณาใส่ชื่อที่แสดง");
        if (String(password || "").length < 8 || password.length > 200) return fail(env, "รหัสผ่านต้องยาวอย่างน้อย 8 ตัว");
        const g = await gh(env, "GET");
        const db = await readJson(g, "users.json", { users: [] });
        if (db.users.length && env.REGISTER_CODE && !same(String(code || ""), env.REGISTER_CODE)) return fail(env, "รหัสเชิญไม่ถูกต้อง", 403);
        if (db.users.some((x) => x.username === u)) return fail(env, "ชื่อผู้ใช้นี้ถูกใช้แล้ว", 409);
        const salt = rnd(16);
        db.users.push({ username: u, name: n, role: db.users.length ? "user" : "admin", salt, iter: ITER, hash: await derive(password, salt, ITER), created: new Date().toISOString() });
        await gh(env, "PATCH", { files: { "users.json": { content: JSON.stringify(db, null, 1) } } });
        return json(env, { ok: true });
      }

      if (url.pathname === "/login" && req.method === "POST") {
        const { username, password } = await req.json();
        const u = String(username || "").trim().toLowerCase();
        const db = await readJson(await gh(env, "GET"), "users.json", { users: [] });
        const user = db.users.find((x) => x.username === u);
        const h = await derive(String(password || ""), user ? user.salt : rnd(16), user ? user.iter : ITER);
        if (!user || !same(h, user.hash)) { await new Promise((r) => setTimeout(r, 700)); return fail(env, "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง", 401); }
        const exp = Math.floor(Date.now() / 1000) + TTL;
        const token = await signToken(env, { u: user.username, n: user.name, r: user.role, exp });
        return json(env, { token, username: user.username, name: user.name, role: user.role, exp });
      }

      // ---- authenticated ----
      const user = await verifyToken(env, (req.headers.get("Authorization") || "").replace(/^Bearer /, ""));
      if (!user) return fail(env, "เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่", 401);

      if (url.pathname === "/records" && req.method === "GET") {
        const g = await gh(env, "GET");
        const recs = await readJson(g, "records.json", []), ph = await readJson(g, "photos.json", {});
        recs.forEach((r) => { if (r.hasPhoto && ph[r.id]) r.photo = ph[r.id]; });
        return json(env, { records: recs });
      }

      if (url.pathname === "/records" && req.method === "PUT") {
        const { upserts = [], deleted = [] } = await req.json();
        if (upserts.length > 50 || deleted.length > 200) return fail(env, "ส่งข้อมูลมากเกินไปในครั้งเดียว", 413);
        const g = await gh(env, "GET");
        const remote = await readJson(g, "records.json", []), rph = await readJson(g, "photos.json", {});
        const map = new Map();
        remote.forEach((r) => { if (r.hasPhoto && rph[r.id]) r.photo = rph[r.id]; map.set(String(r.id), r); });
        for (const r of upserts) {
          if (typeof r.id !== "number" || map.has(String(r.id))) continue; // never overwrite existing
          map.set(String(r.id), { ...r, by: user.u });
        }
        for (const id of deleted) {
          const r = map.get(String(id));
          if (r && (user.r === "admin" || r.by === user.u)) map.delete(String(id));
        }
        const merged = [...map.values()].sort((a, b) => b.id - a.id), ph = {};
        const out = merged.map((r) => { if (r.photo) ph[r.id] = r.photo; const { photo, ...rest } = r; return { ...rest, hasPhoto: !!r.photo }; });
        await gh(env, "PATCH", { files: { "records.json": { content: JSON.stringify(out) }, "photos.json": { content: JSON.stringify(ph) } } });
        return json(env, { records: merged });
      }

      if (url.pathname.startsWith("/api/")) return await handleApi(req, env, url, user);
      return fail(env, "Not found", 404);
    } catch (e) {
      return fail(env, "เซิร์ฟเวอร์ผิดพลาด: " + e.message, 500);
    }
  },
};
