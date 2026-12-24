import { createClient } from "npm:@supabase/supabase-js@2.45.4";

// Evanthe Panel backend v4
// Auth: admin (Supabase Auth, email ada di discord_settings.admin_emails) atau
// header x-ops-key (dipakai cron welcome; hash-nya di discord_settings.ops_key_sha256).

const API = "https://discord.com/api/v10";
const BOT_TOKEN = Deno.env.get("DISCORD_BOT_TOKEN") ?? "";

const sb = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

const DANGEROUS =
  0x8n | 0x10n | 0x20n | 0x2n | 0x4n | 0x2000n | 0x20000n |
  0x10000000n | 0x20000000n | (1n << 40n);

const PERM = {
  ADMIN: 0x8n,
  MANAGE_CHANNELS: 0x10n,
  MANAGE_GUILD: 0x20n,
  VIEW: 0x400n,
  SEND: 0x800n,
  MANAGE_MESSAGES: 0x2000n,
  EMBED: 0x4000n,
  ATTACH: 0x8000n,
  HISTORY: 0x10000n,
  MANAGE_ROLES: 0x10000000n,
  MANAGE_WEBHOOKS: 0x20000000n,
};

function cors(_req: Request) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers":
      "authorization, apikey, content-type, x-client-info, x-ops-key",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Max-Age": "86400",
  };
}

const reply = (req: Request, body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...cors(req), "Content-Type": "application/json" },
  });

async function setting(key: string): Promise<string | null> {
  const { data } = await sb
    .from("discord_settings")
    .select("value")
    .eq("key", key)
    .maybeSingle();
  return data?.value ?? null;
}

async function settings(keys: string[]): Promise<Record<string, string>> {
  const { data } = await sb.from("discord_settings").select("key,value").in("key", keys);
  const out: Record<string, string> = {};
  for (const r of data ?? []) out[r.key] = r.value;
  return out;
}

async function putSetting(key: string, value: string | null) {
  if (value === null || value === "") {
    await sb.from("discord_settings").delete().eq("key", key);
  } else {
    await sb
      .from("discord_settings")
      .upsert({ key, value, updated_at: new Date().toISOString() });
  }
}

async function sha256(s: string) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function authorize(req: Request): Promise<string | null> {
  const ops = req.headers.get("x-ops-key");
  if (ops) {
    const want = await setting("ops_key_sha256");
    return want && (await sha256(ops)) === want ? "ops" : null;
  }
  const jwt = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "");
  if (!jwt) return null;
  const { data, error } = await sb.auth.getUser(jwt);
  const u = data?.user;
  if (error || !u?.email || !u.email_confirmed_at) return null;
  const list = ((await setting("admin_emails")) ?? "")
    .toLowerCase()
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return list.includes(u.email.toLowerCase()) ? u.email : null;
}

class DcError extends Error {
  constructor(public status: number, public body: string) {
    super(`Discord ${status}: ${body.slice(0, 300)}`);
  }
}

async function dc(method: string, path: string, body?: unknown, reason?: string) {
  if (!BOT_TOKEN) throw new DcError(0, "DISCORD_BOT_TOKEN belum diisi di Supabase");
  const headers: Record<string, string> = { Authorization: `Bot ${BOT_TOKEN}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (reason) headers["X-Audit-Log-Reason"] = encodeURIComponent(reason);
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await fetch(API + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (r.status === 429) {
      const j = await r.json().catch(() => ({}));
      await new Promise((res) => setTimeout(res, Math.min(5000, (j.retry_after ?? 1) * 1000)));
      continue;
    }
    if (!r.ok) throw new DcError(r.status, await r.text());
    if (r.status === 204) return null;
    return await r.json();
  }
  throw new DcError(429, "Kena rate limit Discord, coba lagi sebentar");
}

function friendly(e: unknown): string {
  if (e instanceof DcError) {
    if (e.status === 0) return e.body;
    let code = 0, msg = "";
    try {
      const j = JSON.parse(e.body);
      code = j.code;
      msg = j.message;
    } catch (_) { /* ignore */ }
    if (e.status === 403 || code === 50013) {
      return "Bot tidak punya izin untuk ini. Cek role bot Evanthe (butuh izin yang sesuai dan posisinya di atas role lain).";
    }
    if (code === 50001) return "Bot tidak bisa melihat channel itu (Missing Access).";
    if (code === 10003) return "Channel tidak ditemukan.";
    if (code === 10015) return "Webhook tidak ditemukan (mungkin sudah dihapus).";
    if (code === 10008) return "Pesan tidak ditemukan (mungkin sudah dihapus).";
    if (code === 50035) return `Data tidak valid: ${e.body.slice(0, 250)}`;
    return `Discord menolak (${e.status}${code ? "/" + code : ""}): ${msg || e.body.slice(0, 200)}`;
  }
  return (e as Error)?.message ?? String(e);
}

async function guildId(): Promise<string> {
  return (await setting("guild_id")) ?? "1580858998381617306";
}

let botCache: any = null;
async function botUser() {
  if (!botCache) botCache = await dc("GET", "/users/@me");
  return botCache;
}

async function getChannel(slug: string) {
  const { data } = await sb.from("discord_channels").select("*").eq("slug", slug).maybeSingle();
  return data;
}

async function channelIdOf(ch: any): Promise<string | null> {
  if (ch.channel_id) return ch.channel_id;
  const r = await fetch(ch.webhook_url);
  if (!r.ok) return null;
  const j = await r.json();
  await sb.from("discord_channels").update({ channel_id: j.channel_id }).eq("slug", ch.slug);
  return j.channel_id ?? null;
}

function webhookIdOf(url: string) {
  return url.match(/webhooks\/(\d+)\//)?.[1] ?? null;
}

async function listRoles(all = false) {
  if (!BOT_TOKEN) return [];
  try {
    const roles: any[] = await dc("GET", `/guilds/${await guildId()}/roles`);
    return roles
      .filter((r) => r.name !== "@everyone" && !r.managed)
      .filter((r) => all || (BigInt(r.permissions) & DANGEROUS) === 0n)
      .sort((a, b) => b.position - a.position)
      .map((r) => ({ id: r.id, name: r.name, color: r.color }));
  } catch (e) {
    console.error(e);
    return [];
  }
}

const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
const isUrl = (v: string) => /^https?:\/\/\S+$/i.test(v);
const isId = (v: unknown) => typeof v === "string" && /^\d{15,25}$/.test(v);
const isImgData = (v: unknown) =>
  typeof v === "string" && /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(v) &&
  v.length < 10_500_000;

function safeName(name: string, i: number) {
  return `${i}_${name.replace(/[^A-Za-z0-9._-]/g, "_").slice(-60)}`;
}

function slugify(s: string) {
  return s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) ||
    "channel";
}

// ---------- Pesan ----------

function buildEmbed(e: any, files: File[]) {
  const out: any = {};
  const title = str(e?.title, 256);
  const desc = str(e?.description, 4096);
  if (title) out.title = title;
  if (desc) out.description = desc;
  const url = str(e?.url, 2000);
  if (title && isUrl(url)) out.url = url;
  const color = Number(e?.color);
  if (Number.isInteger(color) && color >= 0 && color <= 0xffffff) out.color = color;
  const author = str(e?.author, 256);
  if (author) out.author = { name: author };

  const img = (src: any) => {
    if (Number.isInteger(src?.file) && files[src.file]) {
      return { url: `attachment://${safeName(files[src.file].name, src.file)}` };
    }
    const u = str(src?.url, 2000);
    return isUrl(u) ? { url: u } : undefined;
  };
  const image = img(e?.image);
  if (image) out.image = image;
  const thumb = img(e?.thumbnail);
  if (thumb) out.thumbnail = thumb;
  const footer = str(e?.footer, 2048);
  if (footer) out.footer = { text: footer };
  if (e?.timestamp) out.timestamp = new Date().toISOString();
  if (Array.isArray(e?.fields)) {
    const fields = e.fields
      .slice(0, 25)
      .map((f: any) => ({
        name: str(f?.name, 256).trim(),
        value: str(f?.value, 1024).trim(),
        inline: !!f?.inline,
      }))
      .filter((f: any) => f.name && f.value);
    if (fields.length) out.fields = fields;
  }
  return Object.keys(out).length ? out : null;
}

function buildRows(buttons: any[]) {
  const comps: any[] = [];
  let interactive = false;
  for (const b of buttons.slice(0, 25)) {
    const label = str(b?.label, 80).trim();
    if (!label) continue;
    const emoji = str(b?.emoji, 32).trim();
    const em = emoji ? { emoji: { name: emoji } } : {};
    if (b.kind === "link") {
      const url = str(b.url, 512);
      if (!isUrl(url)) throw new Error(`URL tombol "${label}" tidak valid`);
      comps.push({ type: 2, style: 5, label, url, ...em });
    } else if (b.kind === "role") {
      const id = str(b.roleId, 25);
      if (!isId(id)) throw new Error(`Role tombol "${label}" belum dipilih`);
      const style = [1, 2, 3, 4].includes(b.style) ? b.style : 2;
      comps.push({ type: 2, style, label, custom_id: `role:${id}`, ...em });
      interactive = true;
    } else if (b.kind === "ticket") {
      const style = [1, 2, 3, 4].includes(b.style) ? b.style : 3;
      comps.push({ type: 2, style, label, custom_id: "ticket:open", ...em });
      interactive = true;
    }
  }
  const rows: any[] = [];
  for (let i = 0; i < comps.length; i += 5) rows.push({ type: 1, components: comps.slice(i, i + 5) });
  return { rows, interactive };
}

async function pinMessage(cid: string, mid: string): Promise<string | null> {
  try {
    await dc("PUT", `/channels/${cid}/pins/${mid}`);
    return null;
  } catch (e) {
    return `Pin gagal: ${friendly(e)}`;
  }
}

async function repostSticky(ch: any): Promise<string | null> {
  const { data: st } = await sb.from("discord_sticky").select("*").eq("slug", ch.slug).maybeSingle();
  if (!st || !st.enabled) return null;
  if (st.message_id) {
    await fetch(`${ch.webhook_url}/messages/${st.message_id}`, { method: "DELETE" });
  }
  const { data: blob, error } = await sb.storage.from("sticky").download(st.file_path);
  if (error || !blob) return "Foto sticky tidak ditemukan di penyimpanan";
  const fd = new FormData();
  fd.append(
    "payload_json",
    JSON.stringify({
      content: st.content ?? "",
      allowed_mentions: { parse: [] },
      attachments: [{ id: 0, filename: st.file_name }],
    }),
  );
  fd.append("files[0]", blob, st.file_name);
  const r = await fetch(`${ch.webhook_url}?wait=true`, { method: "POST", body: fd });
  if (!r.ok) return `Sticky gagal dikirim (${r.status})`;
  const m = await r.json();
  await sb
    .from("discord_sticky")
    .update({ message_id: m.id, updated_at: new Date().toISOString() })
    .eq("slug", ch.slug);
  return null;
}

// ---------- Sticky otomatis ----------
// Dipanggil cron tiap menit (lewat welcome_tick). Untuk tiap sticky aktif, lihat pesan
// paling baru di channel. Kalau itu bukan sticky, sticky dipindah ke bawah.
// - Pesan dari bot/webhook panel sendiri yang masih baru (< 30 detik) dilewati,
//   karena panel sudah memindah sticky sendiri setelah mengirim.
// - Sticky yang baru dipasang/dipindah (< 30 detik) tidak disentuh dulu (cooldown).
// - Maksimal STICKY_MAX_PER_TICK sticky dipindah per putaran supaya aman dari rate limit.
const STICKY_COOLDOWN_MS = 30_000;
const STICKY_MAX_PER_TICK = 10;

async function stickyTick() {
  const { data: rows } = await sb.from("discord_sticky").select("*").eq("enabled", true);
  if (!rows?.length) return { sticky_moved: 0 };
  const { data: chans } = await sb
    .from("discord_channels")
    .select("*")
    .in("slug", rows.map((r: any) => r.slug));
  const bySlug = new Map<string, any>((chans ?? []).map((c: any) => [c.slug, c]));
  let me: any = null;
  try {
    me = await botUser();
  } catch (_) { /* tetap jalan, cek bot dilewati */ }
  let moved = 0;
  const errors: string[] = [];
  for (const st of rows) {
    if (moved >= STICKY_MAX_PER_TICK) break;
    const ch = bySlug.get(st.slug);
    if (!ch) continue;
    if (st.updated_at && Date.now() - Date.parse(st.updated_at) < STICKY_COOLDOWN_MS) continue;
    const cid = await channelIdOf(ch);
    if (!cid) continue;
    let last: any = null;
    try {
      const list: any = await dc("GET", `/channels/${cid}/messages?limit=1`);
      last = Array.isArray(list) ? list[0] ?? null : null;
    } catch (e) {
      const why = e instanceof DcError && e.status === 403
        ? "bot belum boleh melihat channel ini (butuh izin View Channel dan Read Message History)"
        : friendly(e);
      errors.push(`#${ch.label ?? ch.slug}: ${why}`);
      continue;
    }
    if (last && st.message_id && last.id === st.message_id) continue; // sticky sudah paling bawah
    if (last) {
      const own = (me && last.author?.id === me.id) ||
        (last.webhook_id && ch.webhook_url && last.webhook_id === webhookIdOf(ch.webhook_url));
      const fresh = Date.now() - Date.parse(last.timestamp) < STICKY_COOLDOWN_MS;
      if (own && fresh) continue; // panel sedang mengirim, biar panel yang memindah sticky
    }
    const w = await repostSticky(ch);
    if (w) errors.push(`#${ch.label ?? ch.slug}: ${w}`);
    else moved++;
  }
  await putSetting("sticky_auto_error", errors.length ? errors.slice(0, 5).join(" | ").slice(0, 1000) : null);
  await putSetting("sticky_auto_last", new Date().toISOString());
  return errors.length ? { sticky_moved: moved, sticky_errors: errors } : { sticky_moved: moved };
}

function previewOf(p: any) {
  return (str(p?.embed?.title, 120) || str(p?.content, 120) || str(p?.embed?.description, 120) ||
    "(lampiran)").replace(/\s+/g, " ");
}

async function handleSend(req: Request, form: FormData, admin: string) {
  const slug = String(form.get("channel") ?? "");
  let payload: any;
  try {
    payload = JSON.parse(String(form.get("payload") ?? "{}"));
  } catch {
    return reply(req, { ok: false, error: "Payload tidak valid" }, 400);
  }
  const editId = Number(form.get("edit") ?? 0);
  const files = form.getAll("files").filter((f): f is File => f instanceof File && f.size > 0);
  const total = files.reduce((a, f) => a + f.size, 0);
  if (files.length > 6 || total > 10 * 1024 * 1024) {
    return reply(req, { ok: false, error: "Maksimal 6 file dengan total 10 MB" }, 400);
  }
  const ch = await getChannel(slug);
  if (!ch) return reply(req, { ok: false, error: "Channel tidak ditemukan" }, 404);

  const content = str(payload.content, 2000);
  const embed = payload.embed ? buildEmbed(payload.embed, files) : null;
  let rows: any[] = [];
  let interactive = false;
  try {
    const r = buildRows(Array.isArray(payload.buttons) ? payload.buttons : []);
    rows = r.rows;
    interactive = r.interactive;
  } catch (e) {
    return reply(req, { ok: false, error: (e as Error).message }, 400);
  }
  if (!content && !embed && files.length === 0 && !editId) {
    return reply(req, { ok: false, error: "Pesan kosong" }, 400);
  }

  const body: any = {
    content,
    embeds: embed ? [embed] : [],
    components: rows,
    allowed_mentions: form.get("mentions") === "1" ? { parse: ["everyone", "roles", "users"] } : { parse: [] },
  };
  const username = str(payload.username, 80).trim();
  const avatar = str(payload.avatar_url, 2000);

  // ----- Edit pesan lama -----
  if (editId) {
    const { data: old } = await sb.from("discord_messages").select("*").eq("id", editId).maybeSingle();
    if (!old) return reply(req, { ok: false, error: "Riwayat pesan tidak ditemukan" }, 404);
    if (old.slug !== slug) return reply(req, { ok: false, error: "Channel pesan tidak boleh diganti saat edit" }, 400);
    delete body.allowed_mentions;
    try {
      if (old.mode === "bot") {
        await dc("PATCH", `/channels/${old.channel_id}/messages/${old.message_id}`, body);
      } else {
        if (interactive) return reply(req, { ok: false, error: "Pesan webhook tidak bisa diberi tombol role/tiket. Kirim ulang sebagai pesan baru." }, 400);
        const r = await fetch(`${ch.webhook_url}/messages/${old.message_id}?with_components=true`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!r.ok) throw new DcError(r.status, await r.text());
      }
    } catch (e) {
      return reply(req, { ok: false, error: friendly(e) }, 502);
    }
    await sb.from("discord_messages").update({ payload, preview: previewOf(payload) }).eq("id", editId);
    return reply(req, { ok: true, edited: true, warnings: [] });
  }

  let init: { body: BodyInit; headers: Record<string, string> };
  const webhookExtra: any = {};
  if (!interactive) {
    if (username) webhookExtra.username = username;
    if (isUrl(avatar)) webhookExtra.avatar_url = avatar;
  }
  const fullBody = { ...body, ...webhookExtra };
  if (files.length) {
    const fd = new FormData();
    fd.append(
      "payload_json",
      JSON.stringify({
        ...fullBody,
        attachments: files.map((f, i) => ({ id: i, filename: safeName(f.name, i) })),
      }),
    );
    files.forEach((f, i) => fd.append(`files[${i}]`, f, safeName(f.name, i)));
    init = { body: fd, headers: {} };
  } else {
    init = { body: JSON.stringify(fullBody), headers: { "Content-Type": "application/json" } };
  }

  const wantPin = form.get("pin") === "1";
  let res: Response;
  let mode: "bot" | "webhook";
  const cid = await channelIdOf(ch);
  if (interactive) {
    if (!BOT_TOKEN) {
      return reply(req, { ok: false, error: "Tombol role/tiket butuh bot: DISCORD_BOT_TOKEN belum diisi di Supabase" }, 400);
    }
    if (!cid) return reply(req, { ok: false, error: "ID channel tidak bisa dibaca" }, 500);
    mode = "bot";
    res = await fetch(`${API}/channels/${cid}/messages`, {
      method: "POST",
      headers: { Authorization: `Bot ${BOT_TOKEN}`, ...init.headers },
      body: init.body,
    });
  } else {
    mode = "webhook";
    res = await fetch(`${ch.webhook_url}?wait=true&with_components=true`, {
      method: "POST",
      headers: init.headers,
      body: init.body,
    });
  }
  if (!res.ok) {
    const t = await res.text();
    console.error("discord error", res.status, t);
    return reply(req, { ok: false, error: friendly(new DcError(res.status, t)) }, 502);
  }
  const msg = await res.json();
  const warnings: string[] = [];
  await sb.from("discord_messages").insert({
    slug,
    channel_id: cid ?? msg.channel_id,
    message_id: msg.id,
    mode,
    preview: previewOf(payload),
    payload: { ...payload, embed: payload.embed ? { ...payload.embed, image: undefined, thumbnail: undefined } : null },
    created_by: admin,
  });
  if (wantPin) {
    const w = cid ? await pinMessage(cid, msg.id) : "ID channel tidak bisa dibaca";
    if (w) warnings.push(w);
  }
  const sw = await repostSticky(ch);
  if (sw) warnings.push(sw);
  const link = `https://discord.com/channels/${await guildId()}/${cid ?? msg.channel_id}/${msg.id}`;
  return reply(req, { ok: true, mode, message_id: msg.id, link, warnings });
}

async function handleStickySet(req: Request, form: FormData) {
  const ch = await getChannel(String(form.get("channel") ?? ""));
  if (!ch) return reply(req, { ok: false, error: "Channel tidak ditemukan" }, 404);
  const content = str(form.get("content"), 2000);
  const file = form.get("file");
  const { data: cur } = await sb.from("discord_sticky").select("*").eq("slug", ch.slug).maybeSingle();
  let file_path = cur?.file_path as string | undefined;
  let file_name = cur?.file_name as string | undefined;
  if (file instanceof File && file.size > 0) {
    if (!/^image\/(png|jpeg|gif|webp)$/.test(file.type)) {
      return reply(req, { ok: false, error: "Sticky harus gambar PNG, JPG, GIF, atau WEBP" }, 400);
    }
    if (file.size > 8 * 1024 * 1024) return reply(req, { ok: false, error: "Ukuran foto maksimal 8 MB" }, 400);
    const name = safeName(file.name, 0);
    const path = `${ch.slug}/${Date.now()}_${name}`;
    const up = await sb.storage.from("sticky").upload(path, file, { contentType: file.type });
    if (up.error) return reply(req, { ok: false, error: "Gagal menyimpan foto" }, 500);
    if (cur?.file_path) await sb.storage.from("sticky").remove([cur.file_path]);
    file_path = path;
    file_name = name;
  }
  if (!file_path || !file_name) return reply(req, { ok: false, error: "Pilih foto untuk sticky dulu" }, 400);
  const { error } = await sb.from("discord_sticky").upsert({
    slug: ch.slug,
    enabled: true,
    file_path,
    file_name,
    content,
    message_id: cur?.message_id ?? null,
    updated_at: new Date().toISOString(),
  });
  if (error) return reply(req, { ok: false, error: "Gagal menyimpan pengaturan sticky" }, 500);
  const w = await repostSticky(ch);
  return reply(req, { ok: !w, error: w ?? undefined });
}

// ---------- Welcome ----------

const WELCOME_KEYS = [
  "welcome_enabled",
  "welcome_channel_id",
  "welcome_title",
  "welcome_text",
  "welcome_image_url",
  "welcome_thumb",
  "welcome_color",
  "welcome_role_id",
  "welcome_ping",
  "welcome_last",
  "welcome_error",
  "welcome_count",
];

const WELCOME_DEFAULT = {
  welcome_title: "Welcome to Evanthe, {name}! 🌸",
  welcome_text:
    "Hey {user}, so glad you found us! ✨\n\n" +
    "📜 Read the rules in <#1580859000977621086>\n" +
    "🧭 Learn how to join in <#1580860031966904330>\n" +
    "🎭 Pick your roles in **Channels & Roles**\n" +
    "💬 Say hi in <#1580860690649063424>\n\n" +
    "You are member **#{count}** of {server}. Have fun! ⛏️",
  welcome_color: String(0xf29cc4),
  welcome_ping: "1",
  welcome_thumb: "1",
};

async function welcomeConfig() {
  const s = await settings(WELCOME_KEYS);
  return { ...WELCOME_DEFAULT, ...s } as Record<string, string>;
}

function fill(t: string, m: any, guildName: string, count: number) {
  const name = m.nick || m.user.global_name || m.user.username;
  return t
    .replaceAll("{user}", `<@${m.user.id}>`)
    .replaceAll("{name}", name)
    .replaceAll("{username}", m.user.username)
    .replaceAll("{server}", guildName)
    .replaceAll("{count}", String(count));
}

function avatarUrl(u: any) {
  return u.avatar
    ? `https://cdn.discordapp.com/avatars/${u.id}/${u.avatar}.png?size=256`
    : `https://cdn.discordapp.com/embed/avatars/${Number((BigInt(u.id) >> 22n) % 6n)}.png`;
}

async function postWelcome(cfg: Record<string, string>, m: any, channelId: string, count: number, guildName: string, test = false) {
  const embed: any = {
    title: fill(cfg.welcome_title ?? "", m, guildName, count).slice(0, 256) || undefined,
    description: fill(cfg.welcome_text ?? "", m, guildName, count).slice(0, 4096) || undefined,
    color: Number(cfg.welcome_color) || 0xf29cc4,
    footer: { text: test ? "Preview welcome (tes dari panel)" : `Evanthe • Member #${count}` },
    timestamp: new Date().toISOString(),
  };
  if (cfg.welcome_thumb === "1") embed.thumbnail = { url: avatarUrl(m.user) };
  if (isUrl(cfg.welcome_image_url ?? "")) embed.image = { url: cfg.welcome_image_url };
  const ping = cfg.welcome_ping === "1" && !test;
  await dc("POST", `/channels/${channelId}/messages`, {
    content: ping ? `<@${m.user.id}>` : "",
    embeds: [embed],
    allowed_mentions: { users: ping ? [m.user.id] : [] },
  });
}

async function boosterSync(gid: string, members: any[]) {
  const rid = await setting("booster_role_id");
  if (!isId(rid)) return 0;
  let changed = 0;
  for (const m of members) {
    if (m.user.bot) continue;
    const has = m.roles.includes(rid);
    const boosting = !!m.premium_since;
    if (has === boosting) continue;
    await dc(boosting ? "PUT" : "DELETE", `/guilds/${gid}/members/${m.user.id}/roles/${rid}`, undefined, "Evanthe booster role")
      .then(() => changed++).catch((e) => console.error("booster", friendly(e)));
  }
  return changed;
}

async function listMembers(gid: string) {
  let members: any[] = [];
  let after = "0";
  for (let page = 0; page < 10; page++) {
    const batch: any[] = await dc("GET", `/guilds/${gid}/members?limit=1000&after=${after}`);
    members = members.concat(batch);
    if (batch.length < 1000) break;
    after = batch[batch.length - 1].user.id;
  }
  return members;
}

// Forum (bug/suggestion): post baru otomatis nge-tag staff sekali per thread.
async function forumTick() {
  const cfg = await settings(["forum_ping_channels", "forum_ping_roles"]);
  const chans = (cfg.forum_ping_channels ?? "").split(",").filter(isId);
  const roles = (cfg.forum_ping_roles ?? "").split(",").filter(isId);
  if (!chans.length || !roles.length) return { forum: 0 };
  const gid = await guildId();
  const act: any = await dc("GET", `/guilds/${gid}/threads/active`);
  const threads = (act.threads ?? []).filter((t: any) => chans.includes(t.parent_id) && Date.now() - Number((BigInt(t.id) >> 22n) + 1420070400000n) < 864e5);
  if (!threads.length) return { forum: 0 };
  const { data: done } = await sb.from("discord_forum_pinged").select("thread_id").in("thread_id", threads.map((t: any) => t.id));
  const doneSet = new Set((done ?? []).map((d: any) => d.thread_id));
  let n = 0;
  for (const t of threads) {
    if (doneSet.has(t.id)) continue;
    const { error } = await sb.from("discord_forum_pinged").insert({ thread_id: t.id });
    if (error) continue;
    await dc("POST", `/channels/${t.id}/messages`, {
      content: `${roles.map((r) => `<@&${r}>`).join(" ")} ✿ new post from <@${t.owner_id}>! A staff member will reply here soon.`,
      allowed_mentions: { roles, users: [] },
    }).catch((e) => console.error("forum", friendly(e)));
    n++;
  }
  return { forum: n };
}

// ---------- Waktu main Minecraft (dari file stats server lewat API Pterodactyl) ----------
// Dipanggil cron tiap 10 menit: {"action":"playtime_tick"}. Hanya file stats yang berubah yang dibaca ulang.

function mcPanel(path: string) {
  const key = Deno.env.get("PANEL_KEY");
  if (!key) throw new Error("PANEL_KEY belum diisi di Supabase");
  const base = (Deno.env.get("PANEL_URL") || "panel.arqonara.com").replace(/^(https?:\/\/)?/, "https://").replace(/\/$/, "");
  const sid = Deno.env.get("PANEL_SERVER") || "6a929837";
  return fetch(`${base}/api/client/servers/${sid}${path}`, {
    headers: { Authorization: `Bearer ${key}`, Accept: "application/json" },
    signal: AbortSignal.timeout(15000),
  });
}

const STATS_DIRS = ["/world/players/stats", "/world/stats"];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function wibDay(d = new Date()): string {
  return new Date(d.getTime() + 7 * 3600e3).toISOString().slice(0, 10);
}

async function playtimeTick() {
  let dir = "";
  let files: { uuid: string; mtime: string }[] = [];
  for (const d of STATS_DIRS) {
    const r = await mcPanel("/files/list?directory=" + encodeURIComponent(d));
    if (!r.ok) continue;
    const j = await r.json();
    files = (j.data ?? [])
      .map((x: any) => x.attributes)
      .filter((a: any) => a?.is_file && /\.json$/i.test(a.name) && UUID_RE.test(a.name.slice(0, -5)))
      .map((a: any) => ({ uuid: a.name.slice(0, -5).toLowerCase(), mtime: String(a.modified_at ?? "") }));
    dir = d;
    break;
  }
  if (!dir) throw new Error("Folder stats tidak ditemukan di server");

  const names = new Map<string, string>();
  try {
    const r = await mcPanel("/files/contents?file=" + encodeURIComponent("/usercache.json"));
    if (r.ok) for (const u of JSON.parse(await r.text())) if (u?.uuid && u?.name) names.set(String(u.uuid).toLowerCase(), String(u.name));
  } catch (_) { /* nama lama tetap dipakai */ }

  const { data: known } = await sb.from("playtime_players").select("uuid,name,file_mtime");
  const prev = new Map<string, any>((known ?? []).map((k: any) => [k.uuid, k]));
  const todo = files.filter((f) => prev.get(f.uuid)?.file_mtime !== f.mtime || (names.get(f.uuid) && names.get(f.uuid) !== prev.get(f.uuid)?.name));

  const day = wibDay();
  const players: any[] = [];
  const daily: any[] = [];
  let failed = 0;
  for (let k = 0; k < todo.length; k += 5) {
    await Promise.all(todo.slice(k, k + 5).map(async (f) => {
      try {
        const r = await mcPanel("/files/contents?file=" + encodeURIComponent(`${dir}/${f.uuid}.json`));
        if (!r.ok) { failed++; return; }
        const s = JSON.parse(await r.text());
        const c = s?.stats?.["minecraft:custom"] ?? {};
        const ticks = Math.max(0, Math.floor(Number(c["minecraft:play_time"] ?? c["minecraft:play_one_minute"] ?? 0)) || 0);
        const old = prev.get(f.uuid);
        const row: any = { uuid: f.uuid, name: names.get(f.uuid) ?? old?.name ?? null, ticks, file_mtime: f.mtime, updated_at: new Date().toISOString() };
        if (!old) { row.base_ticks = ticks; row.first_seen = day; }
        players.push(row);
        daily.push({ uuid: f.uuid, day, ticks });
      } catch (_) { failed++; }
    }));
  }
  // pemain baru dan lama ditulis terpisah supaya base_ticks/first_seen pemain lama tidak tertimpa
  const fresh = players.filter((p) => "base_ticks" in p), old = players.filter((p) => !("base_ticks" in p));
  if (fresh.length) { const { error } = await sb.from("playtime_players").upsert(fresh); if (error) throw error; }
  if (old.length) { const { error } = await sb.from("playtime_players").upsert(old); if (error) throw error; }
  if (daily.length) { const { error } = await sb.from("playtime_daily").upsert(daily); if (error) throw error; }
  return { playtime: { dir, files: files.length, read: players.length, failed } };
}

async function welcomeTick() {
  const cfg = await welcomeConfig();
  const gid = await guildId();
  // auto-role member baru (tanpa harus menyalakan pesan sambutan)
  const welcomeOn = cfg.welcome_enabled === "1" && isId(cfg.welcome_channel_id);
  if (!welcomeOn && !isId(cfg.welcome_role_id) && !isId(await setting("booster_role_id"))) return { skipped: "off" };
  if (!cfg.welcome_last) {
    await putSetting("welcome_last", new Date().toISOString());
    return { started: true };
  }
  // hanya member yang join setelah welcome dinyalakan dan dalam 24 jam terakhir
  const since = [cfg.welcome_last, new Date(Date.now() - 864e5).toISOString()].sort()[1];
  let members: any[] = [];
  try {
    members = await listMembers(gid);
  } catch (e) {
    const msg = e instanceof DcError && e.status === 403
      ? "Bot belum boleh membaca daftar member. Nyalakan 'Server Members Intent' di Discord Developer Portal > Bot."
      : friendly(e);
    await putSetting("welcome_error", msg);
    return { error: msg };
  }
  // member yang masih di layar rules/onboarding (pending) disambut setelah selesai
  const boosted = await boosterSync(gid, members);
  // auto-role: semua member baru yang belum punya role itu (termasuk yang masih di onboarding)
  if (isId(cfg.welcome_role_id)) {
    for (const m of members) {
      if (m.user.bot || m.joined_at <= since || m.roles.includes(cfg.welcome_role_id)) continue;
      await dc("PUT", `/guilds/${gid}/members/${m.user.id}/roles/${cfg.welcome_role_id}`, undefined, "Evanthe auto-role")
        .catch((e) => console.error("autorole", friendly(e)));
    }
  }
  if (!welcomeOn) return { sent: 0, boosted, checked: members.length };
  const cand = members.filter((m) => !m.user.bot && !m.pending && m.joined_at > since);
  if (!cand.length) return { sent: 0, boosted, checked: members.length };
  const { data: done } = await sb
    .from("discord_welcomed")
    .select("user_id")
    .in("user_id", cand.map((m) => m.user.id));
  const doneSet = new Set((done ?? []).map((d: any) => d.user_id));
  const fresh = cand
    .filter((m) => !doneSet.has(m.user.id))
    .sort((a, b) => a.joined_at.localeCompare(b.joined_at))
    .slice(0, 10);
  let guildName = "Evanthe";
  const count = members.filter((m) => !m.user.bot).length;
  try {
    const g = await dc("GET", `/guilds/${gid}?with_counts=true`);
    guildName = g.name;
  } catch (_) { /* ignore */ }
  let sent = 0;
  for (const m of fresh) {
    // tandai dulu supaya tidak dobel walau ada error setelahnya
    const { error } = await sb.from("discord_welcomed").insert({ user_id: m.user.id });
    if (error) continue;
    const ordinal = members.filter((x) => !x.user.bot && x.joined_at <= m.joined_at).length || count;
    try {
      await postWelcome(cfg, m, cfg.welcome_channel_id, ordinal, guildName);
      sent++;
    } catch (e) {
      await putSetting("welcome_error", friendly(e));
      break;
    }
  }
  if (sent) {
    await putSetting("welcome_count", String(Number(cfg.welcome_count ?? 0) + sent));
    await putSetting("welcome_error", null);
  }
  return { sent, boosted, checked: members.length };
}

// ---------- Slash commands ----------

const MANAGE_GUILD = "32";
const MANAGE_MESSAGES = "8192";
const COMMANDS = [
  { name: "ip", description: "Show the Evanthe server address (Java & Bedrock)" },
  { name: "status", description: "Check if the Evanthe server is online and who is playing" },
  { name: "links", description: "All important Evanthe links" },
  { name: "rules", description: "Quick summary of the server rules" },
  { name: "topup", description: "How to top up on Evanthe" },
  { name: "codes", description: "Active redeem codes everyone can use" },
  {
    name: "order",
    description: "Check your top up order status",
    options: [{ type: 3, name: "id", description: "Order number, e.g. EV-ABC123", required: true, max_length: 20 }],
  },
  { name: "ticket", description: "Open a private support ticket with staff" },
  { name: "roles", description: "Pick your playstyle, edition and ping roles" },
  { name: "help", description: "List of Evanthe bot commands" },
  {
    name: "playtime",
    description: "Who has played the longest on the Evanthe server",
    options: [
      {
        type: 3, name: "period", description: "Time range (default: all time)", required: false,
        choices: [
          { name: "All time", value: "all" },
          { name: "This week", value: "week" },
          { name: "This month", value: "month" },
        ],
      },
      { type: 3, name: "player", description: "Check one player's playtime (in-game name)", required: false, max_length: 32 },
    ],
  },
  {
    name: "starfall",
    description: "Check how many days are left on a Starfall membership",
    options: [{ type: 3, name: "player", description: "In-game name", required: true, min_length: 3, max_length: 17 }],
  },
  {
    name: "say",
    description: "Staff: send a message as the Evanthe bot",
    default_member_permissions: MANAGE_GUILD,
    dm_permission: false,
    options: [
      { type: 3, name: "text", description: "Message text (Markdown allowed)", required: true, max_length: 2000 },
      { type: 7, name: "channel", description: "Channel (default: this one)", required: false, channel_types: [0, 5] },
    ],
  },
  {
    name: "purge",
    description: "Staff: delete recent messages in this channel",
    default_member_permissions: MANAGE_MESSAGES,
    dm_permission: false,
    options: [{ type: 4, name: "amount", description: "How many (2-100)", required: true, min_value: 2, max_value: 100 }],
  },
  {
    name: "slowmode",
    description: "Staff: set slowmode for this channel",
    default_member_permissions: MANAGE_MESSAGES,
    dm_permission: false,
    options: [{ type: 4, name: "seconds", description: "0 to turn off, max 21600", required: true, min_value: 0, max_value: 21600 }],
  },
  {
    name: "welcome-test",
    description: "Staff: preview the welcome message here",
    default_member_permissions: MANAGE_GUILD,
    dm_permission: false,
  },
];

// ---------- Aksi JSON ----------

async function botStatus() {
  const out: any = { tokenSet: !!BOT_TOKEN };
  if (!BOT_TOKEN) return out;
  try {
    const me = await botUser();
    out.bot = { id: me.id, username: me.username, avatar: me.avatar ? avatarUrl(me) : null };
    const gid = await guildId();
    const g = await dc("GET", `/guilds/${gid}?with_counts=true`);
    out.guild = {
      id: g.id,
      name: g.name,
      icon: g.icon ? `https://cdn.discordapp.com/icons/${g.id}/${g.icon}.png?size=256` : null,
      banner: g.banner ? `https://cdn.discordapp.com/banners/${g.id}/${g.banner}.png?size=600` : null,
      members: g.approximate_member_count,
      online: g.approximate_presence_count,
      boostTier: g.premium_tier,
      boosts: g.premium_subscription_count,
      systemChannel: g.system_channel_id,
      description: g.description,
    };
    const member = await dc("GET", `/guilds/${gid}/members/${me.id}`);
    let perms = 0n;
    const everyone = g.roles.find((r: any) => r.id === gid);
    if (everyone) perms |= BigInt(everyone.permissions);
    for (const rid of member.roles) {
      const r = g.roles.find((x: any) => x.id === rid);
      if (r) perms |= BigInt(r.permissions);
    }
    const has = (p: bigint) => (perms & PERM.ADMIN) !== 0n || (perms & p) !== 0n;
    out.perms = {
      admin: (perms & PERM.ADMIN) !== 0n,
      manageWebhooks: has(PERM.MANAGE_WEBHOOKS),
      manageChannels: has(PERM.MANAGE_CHANNELS),
      manageRoles: has(PERM.MANAGE_ROLES),
      manageGuild: has(PERM.MANAGE_GUILD),
      manageMessages: has(PERM.MANAGE_MESSAGES),
    };
    const top = Math.max(0, ...member.roles.map((rid: string) => g.roles.find((x: any) => x.id === rid)?.position ?? 0));
    out.topRolePosition = top;
    out.inGuild = true;
    try {
      await dc("GET", `/guilds/${gid}/members?limit=1`);
      out.membersIntent = true;
    } catch (_) {
      out.membersIntent = false;
    }
  } catch (e) {
    out.error = friendly(e);
    out.inGuild = false;
  }
  return out;
}

async function guildChannels() {
  const list: any[] = await dc("GET", `/guilds/${await guildId()}/channels`);
  const cats = new Map(list.filter((c) => c.type === 4).map((c) => [c.id, c]));
  return list
    .filter((c) => [0, 5, 4, 15].includes(c.type))
    .sort((a, b) => {
      const pa = a.type === 4 ? a.position : (cats.get(a.parent_id)?.position ?? -1);
      const pb = b.type === 4 ? b.position : (cats.get(b.parent_id)?.position ?? -1);
      if (pa !== pb) return pa - pb;
      if ((a.type === 4) !== (b.type === 4)) return a.type === 4 ? -1 : 1;
      return a.position - b.position;
    })
    .map((c) => ({
      id: c.id,
      name: c.name,
      type: c.type,
      parent: c.parent_id ? cats.get(c.parent_id)?.name ?? null : null,
      parent_id: c.parent_id ?? null,
    }));
}

async function whList() {
  const gid = await guildId();
  const hooks: any[] = await dc("GET", `/guilds/${gid}/webhooks`);
  const { data: reg } = await sb.from("discord_channels").select("slug,label,emoji,sort,webhook_url,channel_id");
  const byId = new Map((reg ?? []).map((r: any) => [webhookIdOf(r.webhook_url), r]));
  return hooks
    .filter((h) => h.type === 1)
    .map((h) => {
      const r: any = byId.get(h.id);
      return {
        id: h.id,
        name: h.name,
        channel_id: h.channel_id,
        avatar: h.avatar ? `https://cdn.discordapp.com/avatars/${h.id}/${h.avatar}.png?size=128` : null,
        creator: h.user?.username ?? null,
        byBot: h.application_id ? true : false,
        registered: r ? { slug: r.slug, label: r.label, emoji: r.emoji, sort: r.sort } : null,
      };
    });
}

async function registerWebhook(hook: any, label: string, emoji: string) {
  if (!hook.token) throw new Error("Token webhook tidak bisa dibaca bot (butuh izin Manage Webhooks).");
  const url = `https://discord.com/api/webhooks/${hook.id}/${hook.token}`;
  let slug = slugify(label);
  const { data: exists } = await sb.from("discord_channels").select("slug").eq("slug", slug).maybeSingle();
  if (exists) slug = `${slug}-${hook.id.slice(-4)}`;
  const { data: max } = await sb.from("discord_channels").select("sort").order("sort", { ascending: false }).limit(1);
  const { error } = await sb.from("discord_channels").insert({
    slug,
    label: label.slice(0, 60),
    emoji: emoji.slice(0, 8) || "💬",
    sort: (max?.[0]?.sort ?? 0) + 1,
    webhook_url: url,
    channel_id: hook.channel_id,
  });
  if (error) throw new Error("Gagal menyimpan webhook ke panel: " + error.message);
  return slug;
}

async function allowBotIn(channelId: string): Promise<string | null> {
  try {
    const me = await botUser();
    await dc("PUT", `/channels/${channelId}/permissions/${me.id}`, {
      type: 1,
      allow: (PERM.VIEW | PERM.SEND | PERM.EMBED | PERM.ATTACH | PERM.HISTORY).toString(),
      deny: "0",
    }, "Evanthe bot boleh kirim di channel ini");
    return null;
  } catch (e) {
    return `Bot belum bisa diberi akses kirim di channel itu: ${friendly(e)}`;
  }
}

// ---------- Status server (Utama / Cadangan / Nggak dipakai) ----------
// Disimpan di discord_settings "servers" (JSON). Server Utama jadi alamat /ip & /status,
// muncul di pesan status #join (diedit, bukan kirim baru), dan alamat lama di pesan panel
// lain (kecuali pengumuman/changelog) diganti otomatis.
type Srv = { key: string; name: string; java: string; bedrock: string; status: "main" | "backup" | "off" };
const SRV_DEFAULT: Srv[] = [
  { key: "pierro", name: "Pierro", java: "pierro.arqonara.com:25252", bedrock: "pierro.arqonara.com:25230", status: "main" },
  { key: "irminsul", name: "Irminsul", java: "irminsul.arqonara.com:25229", bedrock: "irminsul.arqonara.com:25367", status: "backup" },
  { key: "zknesia", name: "Zknesia", java: "sgp-3.zknesia.app:19156", bedrock: "sgp-3.zknesia.app:19449", status: "off" },
];
const SRV_CH = "how-to-join";
const SRV_SKIP = ["announcements", "changelog"];
async function serversGet(): Promise<Srv[]> {
  try {
    const v = JSON.parse((await setting("servers")) ?? "null");
    if (Array.isArray(v) && v.length) return v;
  } catch (_) { /* pakai bawaan */ }
  return SRV_DEFAULT;
}
const hostPort = (a: string) => { const i = a.lastIndexOf(":"); return i > 0 ? [a.slice(0, i), a.slice(i + 1)] : [a, ""]; };
function serverEmbed(list: Srv[]) {
  const lab = { main: "🟢 Main server", backup: "🟡 Backup", off: "⚫ Not in use" };
  const ord = { main: 0, backup: 1, off: 2 };
  const fields = [...list].sort((a, b) => ord[a.status] - ord[b.status]).map((x) => {
    const [bh, bp] = hostPort(x.bedrock);
    return {
      name: `${lab[x.status]} · ${x.name}`,
      value: x.status === "off" ? "Not used right now." : `☕ Java: \`${x.java}\`\n📱 Bedrock: \`${bh}\` port \`${bp}\``,
      inline: false,
    };
  });
  return {
    title: "🌸 Evanthe server status",
    color: 0xF29CC4,
    description: "Join the 🟢 **main server**. Backup servers only open when staff announce it, and their world is separate.",
    fields,
    footer: { text: "Evanthe ✿ updated automatically" },
    timestamp: new Date().toISOString(),
  };
}
async function serverMsgSync(list: Srv[]): Promise<{ link?: string; warn?: string }> {
  const ch = await getChannel(SRV_CH);
  if (!ch?.webhook_url) return { warn: "Webhook #join belum terdaftar di panel" };
  const body = { embeds: [serverEmbed(list)] };
  const old = await setting("server_status_msg");
  if (old) {
    const r = await fetch(`${ch.webhook_url}/messages/${old}`, {
      method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    if (r.ok) return { link: `https://discord.com/channels/${await guildId()}/${ch.channel_id}/${old}` };
  }
  const r = await fetch(`${ch.webhook_url}?wait=true`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...body, allowed_mentions: { parse: [] } }),
  });
  if (!r.ok) return { warn: `Pesan status gagal dikirim (${r.status})` };
  const m = await r.json();
  await putSetting("server_status_msg", m.id);
  await repostSticky(ch).catch(() => null);
  return { link: `https://discord.com/channels/${await guildId()}/${m.channel_id}/${m.id}` };
}
// ---------- Status langsung (satu pesan, diedit tiap menit lewat welcome_tick) ----------
// Menyala kalau discord_settings "live_status_channel" berisi id channel. Isi: pemain online + kode redeem
// yang berlaku untuk semua pemain. Kode terbatas, kode pembeli, dan hadiah besar tidak pernah ditampilkan.
const LIVE_MAX_ASTRAL = 500, LIVE_MAX_REX = 50000;
async function liveCodes(): Promise<string[]> {
  const out: string[] = [];
  const r = await mcPanel("/files/contents?file=" + encodeURIComponent("/world/ziellskills/gacha/codes.json"));
  if (!r.ok) throw new Error(`codes.json tidak terbaca (${r.status})`);
  for (const [code, c] of Object.entries<any>(JSON.parse(await r.text()))) {
    if (c.maxUses !== 0 || c.product || c.order || c.pass || c.status === "revoked") continue;
    const astral = c.tickets ?? 0, rex = c.rex ?? 0;
    if (astral >= LIVE_MAX_ASTRAL || rex >= LIVE_MAX_REX) continue;
    out.push(`\`${code}\` → ${[astral && `${astral} Astral`, rex && `${rex} Rex`].filter(Boolean).join(" + ")}`);
  }
  // file ini baru ada setelah /redeemcode global dipakai pertama kali
  const g = await mcPanel("/files/contents?file=" + encodeURIComponent("/world/ziellskills/gacha/global_codes.json"));
  if (g.ok) {
    const now = Date.now() / 1000;
    for (const [code, c] of Object.entries<any>(JSON.parse(await g.text()))) {
      if (c.revoked || (c.expires && c.expires <= now)) continue;
      out.push(`\`${code}\` → ${c.product}${c.expires ? ` (ends <t:${c.expires}:R>)` : ""}`);
    }
  }
  return out;
}
async function liveEmbed() {
  const main = (await serversGet()).find((x) => x.status === "main")!;
  const r = await fetch(`https://api.mcstatus.io/v2/status/java/${encodeURIComponent(main.java)}`, { signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error(`mcstatus ${r.status}`); // pesan lama dibiarkan, jangan bilang offline
  const s = await r.json();
  let codes: string[];
  try {
    codes = await liveCodes();
    await putSetting("live_status_codes", JSON.stringify(codes));
  } catch (_) {
    codes = JSON.parse((await setting("live_status_codes")) ?? "[]");
  }
  const names: string[] = (s.players?.list ?? []).map((p: any) => String(p.name_clean).replace(/([_*~`|\\])/g, "\\$1"));
  const online = s.players?.online ?? 0, more = online - names.length;
  if (names.length && more > 0) names.push(`+${more} more`);
  const [bh, bp] = hostPort(main.bedrock);
  return {
    title: s.online ? "🟢 Evanthe is online" : "🔴 Evanthe is offline",
    color: s.online ? 0x7cc576 : 0xe06c75,
    description: `Last checked <t:${Math.floor(Date.now() / 1000)}:R>`,
    fields: [
      ...(s.online
        ? [{ name: `👥 Players (${online}/${s.players?.max ?? "?"})`, value: names.join("\n").slice(0, 1000) || "Nobody is playing right now.", inline: false }]
        : [{ name: "👥 Players", value: "The server is restarting or under maintenance.", inline: false }]),
      { name: "🎁 Active redeem codes", value: codes.length ? `${codes.join("\n").slice(0, 900)}\n\nType \`/redeem <code>\` in game. Each code works once per player.` : "No active codes right now.", inline: false },
      { name: "🧭 Join", value: `☕ Java: \`${main.java}\`\n📱 Bedrock: \`${bh}\` port \`${bp}\``, inline: false },
    ],
    footer: { text: "Evanthe ✿ updates every minute" },
  };
}
async function liveStatusTick() {
  const ch = await setting("live_status_channel");
  if (!isId(ch)) return {};
  const body = { embeds: [await liveEmbed()], allowed_mentions: { parse: [] } };
  const old = await setting("live_status_msg");
  if (old) {
    try {
      await dc("PATCH", `/channels/${ch}/messages/${old}`, body);
      return { live_status: "edited" };
    } catch (e) {
      if (!(e instanceof DcError && e.status === 404)) throw e; // cuma kirim baru kalau pesannya dihapus
    }
  }
  const m = await dc("POST", `/channels/${ch}/messages`, body);
  await putSetting("live_status_msg", m.id);
  return { live_status: "sent" };
}

// ganti alamat server lama → baru di pesan yang dikirim panel (lewat webhook channel-nya)
async function swapAddress(oldS: Srv, newS: Srv): Promise<number> {
  const pairs: [string, string][] = [];
  const [oj, ojp] = hostPort(oldS.java), [nj, njp] = hostPort(newS.java);
  const [ob, obp] = hostPort(oldS.bedrock), [nb, nbp] = hostPort(newS.bedrock);
  pairs.push([oldS.java, newS.java]);
  if (ob && obp) pairs.push([`\`${obp}\``, `\`${nbp}\``]);
  pairs.push([oj, nj]);
  if (ob !== oj) pairs.push([ob, nb]);
  const swap = (t: string) => pairs.reduce((a, [x, y]) => (x && x !== y ? a.split(x).join(y) : a), t);
  const { data: all } = await sb.from("discord_messages").select("*").order("id", { ascending: false }).limit(300);
  const rows = (all ?? []).filter((r: any) => JSON.stringify(r.payload ?? {}).includes(oj)).slice(0, 40);
  let n = 0;
  for (const row of rows) {
    if (SRV_SKIP.includes(row.slug)) continue;
    const ch = await getChannel(row.slug);
    if (!ch?.webhook_url || row.mode === "bot") continue;
    try {
      const g = await fetch(`${ch.webhook_url}/messages/${row.message_id}`);
      if (!g.ok) continue;
      const m = await g.json();
      const before = JSON.stringify({ content: m.content, embeds: m.embeds });
      const after = swap(before);
      if (after === before) continue;
      const r = await fetch(`${ch.webhook_url}/messages/${row.message_id}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: after,
      });
      if (!r.ok) continue;
      await sb.from("discord_messages").update({ payload: JSON.parse(swap(JSON.stringify(row.payload ?? {}))) }).eq("id", row.id);
      n++;
    } catch (e) { console.error("swapAddress", e); }
  }
  return n;
}

async function handleJson(req: Request, j: any, admin: string) {
  const a = String(j.action ?? "");
  const gid = await guildId();

  switch (a) {
    case "init": {
      const { data } = await sb.from("discord_channels").select("slug,label,emoji,channel_id,sort").order("sort");
      return reply(req, {
        ok: true,
        channels: data ?? [],
        roles: await listRoles(),
        botReady: !!BOT_TOKEN,
        guildId: gid,
      });
    }
    case "status":
      return reply(req, { ok: true, ...(await botStatus()) });

    case "guild_channels":
      return reply(req, { ok: true, channels: await guildChannels() });

    case "roles_all":
      return reply(req, { ok: true, roles: await listRoles(true) });

    // ----- Webhook manager -----
    case "wh_list":
      return reply(req, { ok: true, webhooks: await whList() });

    case "wh_create": {
      if (!isId(j.channel_id)) return reply(req, { ok: false, error: "Pilih channel dulu" }, 400);
      const name = str(j.name, 80).trim() || "Evanthe";
      if (/discord|clyde/i.test(name)) return reply(req, { ok: false, error: "Nama webhook tidak boleh mengandung 'discord' atau 'clyde'" }, 400);
      const body: any = { name };
      if (j.avatar && isImgData(j.avatar)) body.avatar = j.avatar;
      const hook = await dc("POST", `/channels/${j.channel_id}/webhooks`, body, `Panel: ${admin}`);
      let slug: string | null = null;
      if (j.register !== false) {
        const chs = await guildChannels();
        const chName = chs.find((c) => c.id === j.channel_id)?.name ?? name;
        slug = await registerWebhook(hook, str(j.label, 60) || chName.replace(/^[^a-z0-9]+/i, ""), str(j.emoji, 8));
      }
      return reply(req, { ok: true, id: hook.id, slug });
    }
    case "wh_edit": {
      if (!isId(j.id)) return reply(req, { ok: false, error: "Webhook tidak valid" }, 400);
      const body: any = {};
      if (typeof j.name === "string" && j.name.trim()) {
        if (/discord|clyde/i.test(j.name)) return reply(req, { ok: false, error: "Nama webhook tidak boleh mengandung 'discord' atau 'clyde'" }, 400);
        body.name = j.name.trim().slice(0, 80);
      }
      if (j.avatar === null) body.avatar = null;
      else if (j.avatar && isImgData(j.avatar)) body.avatar = j.avatar;
      if (isId(j.channel_id)) body.channel_id = j.channel_id;
      const hook = await dc("PATCH", `/webhooks/${j.id}`, body, `Panel: ${admin}`);
      if (body.channel_id) {
        await sb.from("discord_channels").update({ channel_id: hook.channel_id }).like("webhook_url", `%/webhooks/${j.id}/%`);
      }
      return reply(req, { ok: true });
    }
    case "wh_bulk": {
      // Ganti nama/avatar semua webhook yang terdaftar di panel sekaligus
      const { data: reg } = await sb.from("discord_channels").select("webhook_url");
      const body: any = {};
      if (typeof j.name === "string" && j.name.trim()) body.name = j.name.trim().slice(0, 80);
      if (j.avatar && isImgData(j.avatar)) body.avatar = j.avatar;
      if (!Object.keys(body).length) return reply(req, { ok: false, error: "Isi nama atau avatar dulu" }, 400);
      let done = 0;
      const errors: string[] = [];
      for (const r of reg ?? []) {
        const res = await fetch(r.webhook_url, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(j.keepNames ? { avatar: body.avatar } : body),
        });
        if (res.ok) done++;
        else errors.push(String(res.status));
        await new Promise((x) => setTimeout(x, 300));
      }
      return reply(req, { ok: errors.length === 0, done, error: errors.length ? `${errors.length} webhook gagal` : undefined });
    }
    case "wh_delete": {
      if (!isId(j.id)) return reply(req, { ok: false, error: "Webhook tidak valid" }, 400);
      await dc("DELETE", `/webhooks/${j.id}`, undefined, `Panel: ${admin}`).catch((e) => {
        if (!(e instanceof DcError && e.status === 404)) throw e;
      });
      const { data: rows } = await sb.from("discord_channels").select("slug").like("webhook_url", `%/webhooks/${j.id}/%`);
      for (const r of rows ?? []) {
        await sb.from("discord_sticky").delete().eq("slug", r.slug);
        await sb.from("discord_channels").delete().eq("slug", r.slug);
      }
      return reply(req, { ok: true });
    }
    case "wh_register": {
      if (!isId(j.id)) return reply(req, { ok: false, error: "Webhook tidak valid" }, 400);
      const hook = await dc("GET", `/webhooks/${j.id}`);
      const slug = await registerWebhook(hook, str(j.label, 60) || hook.name, str(j.emoji, 8));
      return reply(req, { ok: true, slug });
    }
    case "wh_unregister": {
      const slug = str(j.slug, 60);
      await sb.from("discord_sticky").delete().eq("slug", slug);
      await sb.from("discord_channels").delete().eq("slug", slug);
      return reply(req, { ok: true });
    }
    case "ch_update": {
      const slug = str(j.slug, 60);
      const upd: any = {};
      if (typeof j.label === "string" && j.label.trim()) upd.label = j.label.trim().slice(0, 60);
      if (typeof j.emoji === "string") upd.emoji = j.emoji.slice(0, 8);
      if (Number.isInteger(j.sort)) upd.sort = j.sort;
      await sb.from("discord_channels").update(upd).eq("slug", slug);
      return reply(req, { ok: true });
    }
    case "wh_test": {
      const ch = await getChannel(str(j.slug, 60));
      if (!ch) return reply(req, { ok: false, error: "Channel tidak ditemukan" }, 404);
      const r = await fetch(`${ch.webhook_url}?wait=true`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          embeds: [{ description: "✅ Webhook ini aktif. Pesan tes ini akan terhapus otomatis.", color: 0xb79be0 }],
          allowed_mentions: { parse: [] },
        }),
      });
      if (!r.ok) return reply(req, { ok: false, error: friendly(new DcError(r.status, await r.text())) }, 502);
      const m = await r.json();
      await new Promise((x) => setTimeout(x, 8000));
      await fetch(`${ch.webhook_url}/messages/${m.id}`, { method: "DELETE" });
      return reply(req, { ok: true });
    }

    // ----- Riwayat -----
    case "history": {
      const { data } = await sb
        .from("discord_messages")
        .select("id,slug,mode,preview,created_by,created_at,payload")
        .order("id", { ascending: false })
        .limit(40);
      return reply(req, {
        ok: true,
        items: (data ?? []).map((m: any) => ({ ...m, created_by: m.created_by === "ops" ? "sistem" : m.created_by?.split("@")[0] })),
      });
    }
    case "msg_delete": {
      const { data: m } = await sb.from("discord_messages").select("*").eq("id", Number(j.id)).maybeSingle();
      if (!m) return reply(req, { ok: false, error: "Riwayat tidak ditemukan" }, 404);
      try {
        if (m.mode === "bot") await dc("DELETE", `/channels/${m.channel_id}/messages/${m.message_id}`);
        else {
          const ch = await getChannel(m.slug);
          if (ch) {
            const r = await fetch(`${ch.webhook_url}/messages/${m.message_id}`, { method: "DELETE" });
            if (!r.ok && r.status !== 404) throw new DcError(r.status, await r.text());
          }
        }
      } catch (e) {
        if (!(e instanceof DcError && e.status === 404)) return reply(req, { ok: false, error: friendly(e) }, 502);
      }
      await sb.from("discord_messages").delete().eq("id", m.id);
      return reply(req, { ok: true });
    }

    // ----- Sticky -----
    case "sticky_get": {
      const { data } = await sb
        .from("discord_sticky")
        .select("enabled,content,file_name,updated_at")
        .eq("slug", String(j.channel ?? ""))
        .maybeSingle();
      const auto = await settings(["sticky_auto_error", "sticky_auto_last"]);
      return reply(req, {
        ok: true,
        sticky: data ?? null,
        auto_error: auto.sticky_auto_error ?? null,
        auto_last: auto.sticky_auto_last ?? null,
      });
    }
    case "sticky_tick":
      return reply(req, { ok: true, ...(await stickyTick()) });
    case "sticky_repost": {
      const ch = await getChannel(String(j.channel ?? ""));
      if (!ch) return reply(req, { ok: false, error: "Channel tidak ditemukan" }, 404);
      const w = await repostSticky(ch);
      return reply(req, { ok: !w, error: w ?? undefined });
    }
    case "sticky_clear": {
      const ch = await getChannel(String(j.channel ?? ""));
      if (!ch) return reply(req, { ok: false, error: "Channel tidak ditemukan" }, 404);
      const { data: st } = await sb.from("discord_sticky").select("*").eq("slug", ch.slug).maybeSingle();
      if (st?.message_id) await fetch(`${ch.webhook_url}/messages/${st.message_id}`, { method: "DELETE" });
      if (st?.file_path) await sb.storage.from("sticky").remove([st.file_path]);
      await sb.from("discord_sticky").delete().eq("slug", ch.slug);
      return reply(req, { ok: true });
    }

    // ----- Welcome -----
    case "welcome_get": {
      const cfg = await welcomeConfig();
      return reply(req, { ok: true, welcome: cfg });
    }
    case "welcome_set": {
      const w = j.welcome ?? {};
      const turningOn = w.enabled === true;
      if (turningOn && !isId(w.channel_id)) return reply(req, { ok: false, error: "Pilih channel welcome dulu" }, 400);
      await putSetting("welcome_enabled", w.enabled ? "1" : "0");
      await putSetting("welcome_channel_id", isId(w.channel_id) ? w.channel_id : null);
      await putSetting("welcome_title", str(w.title, 256));
      await putSetting("welcome_text", str(w.text, 4000));
      await putSetting("welcome_image_url", isUrl(str(w.image_url, 2000)) ? w.image_url : null);
      await putSetting("welcome_color", Number.isInteger(w.color) ? String(w.color) : String(0xf29cc4));
      await putSetting("welcome_role_id", isId(w.role_id) ? w.role_id : null);
      await putSetting("welcome_ping", w.ping ? "1" : "0");
      await putSetting("welcome_thumb", w.thumb ? "1" : "0");
      if (!(await setting("welcome_last"))) await putSetting("welcome_last", new Date().toISOString());
      return reply(req, { ok: true, warnings: [] });
    }
    case "channel_allow_bot": {
      if (!isId(j.channel_id)) return reply(req, { ok: false, error: "Channel tidak valid" }, 400);
      const w = await allowBotIn(j.channel_id);
      return reply(req, { ok: !w, error: w ?? undefined });
    }
    case "welcome_test": {
      const cfg = await welcomeConfig();
      const target = isId(j.channel_id) ? j.channel_id : cfg.welcome_channel_id;
      if (!isId(target)) return reply(req, { ok: false, error: "Pilih channel untuk tes" }, 400);
      const me = await botUser();
      const g = await dc("GET", `/guilds/${gid}?with_counts=true`);
      await postWelcome(cfg, { user: me, nick: null }, target, g.approximate_member_count ?? 1, g.name, true);
      return reply(req, { ok: true });
    }
    case "playtime_tick": {
      try {
        return reply(req, { ok: true, ...(await playtimeTick()) });
      } catch (e) {
        return reply(req, { ok: false, error: friendly(e) }, 500);
      }
    }
    case "welcome_tick": {
      const w = await welcomeTick().catch((e) => ({ welcome_error: friendly(e) }));
      const f = await forumTick().catch((e) => ({ forum_error: friendly(e) }));
      const st = await stickyTick().catch((e) => ({ sticky_error: friendly(e) }));
      const ls = await liveStatusTick().catch((e) => ({ live_status_error: friendly(e) }));
      return reply(req, { ok: true, ...w, ...f, ...st, ...ls });
    }

    // ----- Profil server & bot -----
    case "guild_profile": {
      const body: any = {};
      if (j.icon && isImgData(j.icon)) body.icon = j.icon;
      if (j.banner && isImgData(j.banner)) body.banner = j.banner;
      if (j.splash && isImgData(j.splash)) body.splash = j.splash;
      if (typeof j.name === "string" && j.name.trim().length >= 2) body.name = j.name.trim().slice(0, 100);
      if (typeof j.description === "string") body.description = j.description.slice(0, 120);
      if (isId(j.system_channel_id)) body.system_channel_id = j.system_channel_id;
      if (Number.isInteger(j.system_channel_flags)) body.system_channel_flags = j.system_channel_flags;
      if (!Object.keys(body).length) return reply(req, { ok: false, error: "Tidak ada yang diubah" }, 400);
      try {
        await dc("PATCH", `/guilds/${gid}`, body, `Panel: ${admin}`);
      } catch (e) {
        const t = e instanceof DcError ? e.body : "";
        if (/banner|splash|BANNER|INVITE_SPLASH/.test(t)) {
          return reply(req, { ok: false, error: "Banner / splash butuh server Boost level 2 (Discord). Ikon tetap bisa diganti." }, 400);
        }
        throw e;
      }
      return reply(req, { ok: true });
    }
    case "bot_profile": {
      const body: any = {};
      if (j.avatar && isImgData(j.avatar)) body.avatar = j.avatar;
      if (j.banner && isImgData(j.banner)) body.banner = j.banner;
      if (!Object.keys(body).length) return reply(req, { ok: false, error: "Pilih gambar dulu" }, 400);
      await dc("PATCH", "/users/@me", body);
      botCache = null;
      return reply(req, { ok: true });
    }
    case "channel_create": {
      const name = str(j.name, 100).trim();
      if (!name) return reply(req, { ok: false, error: "Nama channel kosong" }, 400);
      const body: any = { name, type: [0, 5, 15].includes(j.type) ? j.type : 0 };
      if (isId(j.parent_id)) body.parent_id = j.parent_id;
      if (Array.isArray(j.permission_overwrites)) body.permission_overwrites = j.permission_overwrites;
      if (Array.isArray(j.available_tags)) body.available_tags = j.available_tags;
      if (j.default_reaction_emoji) body.default_reaction_emoji = j.default_reaction_emoji;
      if (Number.isInteger(j.default_sort_order)) body.default_sort_order = j.default_sort_order;
      if (str(j.topic, 1024)) body.topic = str(j.topic, 1024);
      if (Number.isInteger(j.position)) body.position = j.position;
      const ch = await dc("POST", `/guilds/${gid}/channels`, body, `Panel: ${admin}`);
      return reply(req, { ok: true, id: ch.id });
    }
    case "ch_perm": {
      // Atur izin channel/kategori untuk satu role/member: allow & deny berupa string bitfield
      if (!isId(j.channel_id) || !isId(j.target_id)) return reply(req, { ok: false, error: "Channel/target tidak valid" }, 400);
      if (j.remove) {
        await dc("DELETE", `/channels/${j.channel_id}/permissions/${j.target_id}`, undefined, `Panel: ${admin}`);
        return reply(req, { ok: true });
      }
      await dc("PUT", `/channels/${j.channel_id}/permissions/${j.target_id}`, {
        type: j.member ? 1 : 0, allow: String(j.allow ?? "0"), deny: String(j.deny ?? "0"),
      }, `Panel: ${admin}`);
      return reply(req, { ok: true });
    }
    case "ch_edit": {
      if (!isId(j.channel_id)) return reply(req, { ok: false, error: "Channel tidak valid" }, 400);
      const body: any = {};
      for (const k of ["name", "topic", "parent_id", "position", "nsfw", "rate_limit_per_user", "permission_overwrites", "available_tags", "default_reaction_emoji", "lock_permissions"]) if (k in j) body[k] = j[k];
      const ch = await dc("PATCH", `/channels/${j.channel_id}`, body, `Panel: ${admin}`);
      return reply(req, { ok: true, id: ch.id });
    }
    case "ch_delete": {
      if (!isId(j.channel_id)) return reply(req, { ok: false, error: "Channel tidak valid" }, 400);
      await dc("DELETE", `/channels/${j.channel_id}`, undefined, `Panel: ${admin}`);
      await sb.from("discord_channels").delete().eq("channel_id", j.channel_id);
      return reply(req, { ok: true });
    }
    case "ch_info": {
      if (!isId(j.channel_id)) return reply(req, { ok: false, error: "Channel tidak valid" }, 400);
      return reply(req, { ok: true, channel: await dc("GET", `/channels/${j.channel_id}`) });
    }
    case "onboarding_get":
      return reply(req, { ok: true, onboarding: await dc("GET", `/guilds/${gid}/onboarding`) });
    case "onboarding_set": {
      const cur: any = await dc("GET", `/guilds/${gid}/onboarding`);
      const body: any = { prompts: cur.prompts, default_channel_ids: cur.default_channel_ids, enabled: cur.enabled, mode: cur.mode };
      if (Array.isArray(j.default_channel_ids)) body.default_channel_ids = j.default_channel_ids.filter(isId);
      const res = await dc("PUT", `/guilds/${gid}/onboarding`, body, `Panel: ${admin}`);
      return reply(req, { ok: true, default_channel_ids: res.default_channel_ids });
    }
    case "guild_info": {
      const g: any = await dc("GET", `/guilds/${gid}`);
      return reply(req, { ok: true, system_channel_id: g.system_channel_id, system_channel_flags: g.system_channel_flags, rules_channel_id: g.rules_channel_id, features: g.features, premium_tier: g.premium_tier, roles: g.roles.map((r: any) => ({ id: r.id, name: r.name, position: r.position, permissions: r.permissions, tags: r.tags })) });
    }
    case "channel_position": {
      if (!Array.isArray(j.items)) return reply(req, { ok: false, error: "items kosong" }, 400);
      const items = j.items.filter((x: any) => isId(x?.id) && Number.isInteger(x?.position))
        .map((x: any) => ({ id: x.id, position: x.position }));
      await dc("PATCH", `/guilds/${gid}/channels`, items, `Panel: ${admin}`);
      return reply(req, { ok: true });
    }

    // ----- Bot & tiket -----
    case "role_create": {
      const name = str(j.name, 100).trim();
      if (!name) return reply(req, { ok: false, error: "Nama role kosong" }, 400);
      const body: any = { name, permissions: "0", hoist: !!j.hoist, mentionable: !!j.mentionable };
      if (Number.isInteger(j.color)) body.color = j.color;
      const r = await dc("POST", `/guilds/${gid}/roles`, body, `Panel: ${admin}`);
      if (Number.isInteger(j.position)) {
        await dc("PATCH", `/guilds/${gid}/roles`, [{ id: r.id, position: j.position }], `Panel: ${admin}`).catch(() => {});
      }
      return reply(req, { ok: true, id: r.id });
    }
    case "send_json": {
      // Kirim pesan tanpa lampiran lewat JSON (dipakai ops / otomatisasi)
      const fd = new FormData();
      fd.append("channel", str(j.channel, 60));
      fd.append("payload", JSON.stringify(j.payload ?? {}));
      fd.append("mentions", j.mentions ? "1" : "0");
      fd.append("pin", j.pin ? "1" : "0");
      return await handleSend(req, fd, admin);
    }
    case "role_edit": {
      if (!isId(j.role_id)) return reply(req, { ok: false, error: "Role tidak valid" }, 400);
      const body: any = {};
      if (Number.isInteger(j.color)) body.color = j.color;
      if (typeof j.name === "string" && j.name.trim()) body.name = j.name.trim().slice(0, 100);
      if (typeof j.hoist === "boolean") body.hoist = j.hoist;
      if (typeof j.mentionable === "boolean") body.mentionable = j.mentionable;
      await dc("PATCH", `/guilds/${gid}/roles/${j.role_id}`, body, `Panel: ${admin}`);
      return reply(req, { ok: true });
    }
    case "role_give_all": {
      if (!isId(j.role_id)) return reply(req, { ok: false, error: "Role tidak valid" }, 400);
      const members = await listMembers(gid);
      let done = 0;
      for (const m of members) {
        if (m.user.bot || m.roles.includes(j.role_id)) continue;
        await dc("PUT", `/guilds/${gid}/members/${m.user.id}/roles/${j.role_id}`, undefined, `Panel: ${admin}`);
        done++;
      }
      return reply(req, { ok: true, done });
    }
    case "commands_sync": {
      const me = await botUser();
      const res = await dc("PUT", `/applications/${me.id}/guilds/${gid}/commands`, COMMANDS);
      return reply(req, { ok: true, count: Array.isArray(res) ? res.length : 0, names: COMMANDS.map((c) => c.name) });
    }
    case "live_status_preview":
      return reply(req, { ok: true, embed: await liveEmbed() });
    case "servers_get":
      return reply(req, { ok: true, servers: await serversGet(), msg: await setting("server_status_msg") });
    case "servers_set": {
      const inp: any[] = Array.isArray(j.servers) ? j.servers.slice(0, 8) : [];
      const list: Srv[] = inp.map((x) => ({
        key: str(x.key, 30).trim() || slugify(str(x.name, 40)),
        name: str(x.name, 40).trim(),
        java: str(x.java, 120).trim(),
        bedrock: str(x.bedrock, 120).trim(),
        status: ["main", "backup", "off"].includes(x.status) ? x.status : "off",
      }));
      if (!list.length || list.some((x) => !x.name || !/^[^\s:]+:\d{2,5}$/.test(x.java) || !/^[^\s:]+:\d{2,5}$/.test(x.bedrock))) {
        return reply(req, { ok: false, error: "Tiap server butuh nama, alamat Java (host:port), dan Bedrock (host:port)" }, 400);
      }
      if (list.filter((x) => x.status === "main").length !== 1) {
        return reply(req, { ok: false, error: "Harus ada tepat 1 server Utama" }, 400);
      }
      const prev = (await serversGet()).find((x) => x.status === "main");
      const main = list.find((x) => x.status === "main")!;
      await putSetting("servers", JSON.stringify(list));
      await putSetting("server_java", main.java);
      await putSetting("server_bedrock", main.bedrock);
      const s = await serverMsgSync(list);
      let swapped = 0;
      if (prev && (prev.java !== main.java || prev.bedrock !== main.bedrock) && j.swap !== false) swapped = await swapAddress(prev, main);
      return reply(req, { ok: true, link: s.link, warnings: s.warn ? [s.warn] : [], swapped });
    }
    case "bot_settings_get": {
      const s = await settings(["staff_role_id", "ticket_category_id", "server_java", "server_bedrock", "site_url", "booster_role_id"]);
      return reply(req, { ok: true, settings: s });
    }
    case "bot_settings_set": {
      const s = j.settings ?? {};
      if ("staff_role_id" in s) await putSetting("staff_role_id", isId(s.staff_role_id) ? s.staff_role_id : null);
      if ("booster_role_id" in s) await putSetting("booster_role_id", isId(s.booster_role_id) ? s.booster_role_id : null);
      if ("ticket_category_id" in s) await putSetting("ticket_category_id", isId(s.ticket_category_id) ? s.ticket_category_id : null);
      for (const k of ["server_java", "server_bedrock", "site_url"]) {
        if (k in s) await putSetting(k, str(s[k], 200).trim() || null);
      }
      return reply(req, { ok: true });
    }
  }
  return reply(req, { ok: false, error: "Aksi tidak dikenal" }, 400);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(req) });
  if (req.method !== "POST") return reply(req, { ok: false, error: "Method not allowed" }, 405);

  const admin = await authorize(req);
  if (!admin) return reply(req, { ok: false, error: "Tidak diizinkan" }, 401);

  try {
    const ct = req.headers.get("content-type") ?? "";
    if (ct.includes("multipart/form-data")) {
      const form = await req.formData();
      if (form.get("action") === "sticky_set") return await handleStickySet(req, form);
      return await handleSend(req, form, admin);
    }
    const j = await req.json().catch(() => ({}));
    return await handleJson(req, j, admin);
  } catch (e) {
    console.error(e);
    return reply(req, { ok: false, error: friendly(e) }, 500);
  }
});
