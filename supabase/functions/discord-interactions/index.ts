import nacl from "npm:tweetnacl@1.0.3";
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

declare const EdgeRuntime: { waitUntil(p: Promise<unknown>): void };

const PUBLIC_KEY =
  Deno.env.get("DISCORD_PUBLIC_KEY") ??
  "3dfbcb6d3de96425f861f634c828cfa17d9cad24641728c87fe150654d912dbe";
const BOT_TOKEN = Deno.env.get("DISCORD_BOT_TOKEN") ?? "";
const API = "https://discord.com/api/v10";

const sb = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

// Tema Evanthe (sakura pink-ungu)
const PINK = 0xf29cc4, LAVENDER = 0xb79be0, PLUM = 0x5b3f8c;

const VIEW = 1024n, SEND = 2048n, EMBED = 16384n, ATTACH = 32768n, HISTORY = 65536n;
const MANAGE_CHANNELS = 16n, ADMIN = 8n;
const TICKET_ALLOW = VIEW | SEND | EMBED | ATTACH | HISTORY;
const DANGEROUS =
  0x8n | 0x10n | 0x20n | 0x2n | 0x4n | 0x2000n | 0x20000n |
  0x10000000n | 0x20000000n | (1n << 40n);

const CH = {
  rules: "1580859000977621086",
  howToJoin: "1580860031966904330",
  tutorial: "1580860124996706367",
  website: "1580860262347706388",
  topup: "1580860291573358743",
  ticket: "1580860463611383949",
  general: "1580860690649063424",
};

const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });

const eph = (data: any) => json({ type: 4, data: { flags: 64, allowed_mentions: { parse: [] }, ...data } });
const pub = (data: any) => json({ type: 4, data: { allowed_mentions: { parse: [] }, ...data } });

function hex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

function dc(method: string, path: string, body?: unknown) {
  return fetch(API + path, {
    method,
    headers: { Authorization: `Bot ${BOT_TOKEN}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
}

async function setting(key: string): Promise<string | null> {
  const { data } = await sb.from("discord_settings").select("value").eq("key", key).maybeSingle();
  return data?.value ?? null;
}

async function addr() {
  const java = (await setting("server_java")) ?? "pierro.arqonara.com:25252";
  const bedrock = (await setting("server_bedrock")) ?? "pierro.arqonara.com:25230";
  const site = (await setting("site_url")) ?? "https://evanthe.my.id";
  return { java, bedrock, site };
}

// Balas cepat (<3 detik) lalu kirim hasil di background
function deferred(i: any, work: () => Promise<string | any>, ephemeral = true) {
  EdgeRuntime.waitUntil(
    (async () => {
      let msg: any;
      try {
        msg = await work();
      } catch (e) {
        console.error(e);
        msg = "Something went wrong. Please try again or ask staff.";
      }
      const body = typeof msg === "string" ? { content: msg } : msg;
      await fetch(`${API}/webhooks/${i.application_id}/${i.token}/messages/@original`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ allowed_mentions: { parse: [] }, ...body }),
      });
    })(),
  );
  return json({ type: 5, data: ephemeral ? { flags: 64 } : {} });
}

async function toggleRole(i: any, roleId: string): Promise<string> {
  if (!/^\d+$/.test(roleId)) return "Invalid role.";
  const rr = await dc("GET", `/guilds/${i.guild_id}/roles`);
  if (!rr.ok) return "Could not read roles.";
  const roles: any[] = await rr.json();
  const role = roles.find((r) => r.id === roleId);
  if (!role) return "Role not found.";
  if ((BigInt(role.permissions) & DANGEROUS) !== 0n) return "This role can't be taken with a button.";
  const has: boolean = i.member.roles.includes(roleId);
  const res = await dc(has ? "DELETE" : "PUT", `/guilds/${i.guild_id}/members/${i.member.user.id}/roles/${roleId}`);
  if (!res.ok) return "Could not change your role. Staff: make sure the bot role is above this role.";
  return has ? `Removed <@&${roleId}> 🌙` : `You now have <@&${roleId}> 🌸`;
}

async function openTicket(i: any): Promise<string> {
  const userId: string = i.member.user.id;
  const guildId: string = i.guild_id;
  const cr = await dc("GET", `/guilds/${guildId}/channels`);
  if (!cr.ok) return "Could not read channels.";
  const channels: any[] = await cr.json();
  const existing = channels.find((c) => c.topic === `ticket:${userId}`);
  if (existing) return `You already have an open ticket: <#${existing.id}>`;

  const staffRole = await setting("staff_role_id");
  const category = await setting("ticket_category_id");
  const overwrites: any[] = [
    { id: guildId, type: 0, allow: "0", deny: VIEW.toString() },
    { id: userId, type: 1, allow: TICKET_ALLOW.toString(), deny: "0" },
    { id: i.application_id, type: 1, allow: (TICKET_ALLOW | MANAGE_CHANNELS).toString(), deny: "0" },
  ];
  if (staffRole) overwrites.push({ id: staffRole, type: 0, allow: TICKET_ALLOW.toString(), deny: "0" });

  const uname = String(i.member.user.username ?? "user").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 20) || "user";
  const body: any = { name: `ticket-${uname}`, type: 0, topic: `ticket:${userId}`, permission_overwrites: overwrites };
  if (category) body.parent_id = category;
  const created = await dc("POST", `/guilds/${guildId}/channels`, body);
  if (!created.ok) {
    console.error(await created.text());
    return "Could not create the ticket. Please ping a staff member.";
  }
  const ch = await created.json();
  await dc("POST", `/channels/${ch.id}/messages`, {
    content: `<@${userId}>` + (staffRole ? ` <@&${staffRole}>` : ""),
    embeds: [{
      title: "🎫 Ticket opened",
      description:
        "Thanks for reaching out! Tell us what you need help with:\n" +
        "• Your **in-game name** and edition (Java / Bedrock)\n" +
        "• What happened, plus screenshots if you have them\n" +
        "• For top up issues: your **order number** (EV-XXXXXX)\n\n" +
        "Staff will reply here soon. Press **Close ticket** when you're done.",
      color: PINK,
    }],
    allowed_mentions: { users: [userId], roles: staffRole ? [staffRole] : [] },
    components: [{ type: 1, components: [{ type: 2, style: 4, label: "Close ticket", emoji: { name: "🔒" }, custom_id: "ticket:close" }] }],
  });
  return `Your ticket is ready: <#${ch.id}> 🌸`;
}

async function closeTicket(i: any): Promise<Response> {
  const chRes = await dc("GET", `/channels/${i.channel_id}`);
  const ch = chRes.ok ? await chRes.json() : null;
  const topic: string = ch?.topic ?? "";
  if (!topic.startsWith("ticket:")) return eph({ content: "This isn't a ticket channel." });
  const ownerId = topic.slice(7);
  const staffRole = await setting("staff_role_id");
  const perms = BigInt(i.member.permissions ?? "0");
  const isStaff = (staffRole && i.member.roles.includes(staffRole)) || (perms & (ADMIN | MANAGE_CHANNELS)) !== 0n;
  if (i.member.user.id !== ownerId && !isStaff) return eph({ content: "Only the ticket owner or staff can close this ticket." });
  EdgeRuntime.waitUntil((async () => {
    await new Promise((r) => setTimeout(r, 5000));
    await dc("DELETE", `/channels/${i.channel_id}`);
  })());
  return pub({ content: "🔒 Ticket closed. This channel will be deleted in 5 seconds." });
}

// ---------- Slash commands ----------

async function cmdIp() {
  const a = await addr();
  const [bh, bp] = a.bedrock.split(":");
  return eph({
    embeds: [{
      title: "🌸 Join Evanthe",
      color: PINK,
      fields: [
        { name: "☕ Java Edition", value: "```" + a.java + "```", inline: false },
        { name: "📱 Bedrock Edition", value: "```" + bh + "```" + `Port: \`${bp ?? "19132"}\``, inline: false },
      ],
      description: `Need help? Read <#${CH.howToJoin}> or run \`/ticket\`.`,
      footer: { text: "Evanthe • Minecraft SMP" },
    }],
  });
}

async function cmdStatus(i: any) {
  return deferred(i, async () => {
    const a = await addr();
    let s: any = null;
    try {
      const r = await fetch(`https://api.mcstatus.io/v2/status/java/${encodeURIComponent(a.java)}`, {
        signal: AbortSignal.timeout(8000),
      });
      if (r.ok) s = await r.json();
    } catch (_) { /* ignore */ }
    if (!s) return { content: "Couldn't check the server right now. Try again in a minute." };
    if (!s.online) {
      return { embeds: [{ title: "🌙 Evanthe is offline", description: "The server is restarting or under maintenance. Check <#1580861049899458640> for news.", color: PLUM }] };
    }
    const names = (s.players?.list ?? []).map((p: any) => p.name_clean).slice(0, 20);
    return {
      embeds: [{
        title: "🌸 Evanthe is online",
        color: 0x7cc576,
        fields: [
          { name: "Players", value: `${s.players?.online ?? 0} / ${s.players?.max ?? "?"}`, inline: true },
          { name: "Version", value: s.version?.name_clean ?? "?", inline: true },
          ...(names.length ? [{ name: "Playing now", value: names.join(", ").slice(0, 1000), inline: false }] : []),
        ],
        footer: { text: `Java: ${a.java}` },
        timestamp: new Date().toISOString(),
      }],
    };
  }, false);
}

async function cmdLinks() {
  const a = await addr();
  return eph({
    embeds: [{
      title: "🔗 Evanthe links",
      color: LAVENDER,
      description:
        `🌐 **Website**: ${a.site}\n` +
        `💎 **Top up**: ${a.site}/topup.html\n` +
        `📖 **Tutorial & mod download**: ${a.site}/tutorial.html\n` +
        `🔎 **Check order**: ${a.site}/topup-selesai.html\n\n` +
        `📜 <#${CH.rules}> • 🧭 <#${CH.howToJoin}> • 🎫 <#${CH.ticket}>`,
    }],
    components: [{
      type: 1,
      components: [
        { type: 2, style: 5, label: "Website", url: a.site, emoji: { name: "🌐" } },
        { type: 2, style: 5, label: "Top up", url: `${a.site}/topup.html`, emoji: { name: "💎" } },
        { type: 2, style: 5, label: "Tutorial", url: `${a.site}/tutorial.html`, emoji: { name: "📖" } },
      ],
    }],
  });
}

function cmdRules() {
  return eph({
    embeds: [{
      title: "📜 Evanthe rules (short version)",
      color: PINK,
      description:
        "1. Be kind. No harassment, hate speech or drama.\n" +
        "2. No griefing, stealing or killing in claimed bases.\n" +
        "3. No hacks, x-ray, dupes or unfair mods.\n" +
        "4. No spam, ads or NSFW.\n" +
        "5. Follow staff instructions. Report problems with `/ticket`.\n\n" +
        `Full rules: <#${CH.rules}>`,
    }],
  });
}

async function cmdTopup() {
  const a = await addr();
  return eph({
    embeds: [{
      title: "💎 How to top up",
      color: LAVENDER,
      description:
        `1. Open ${a.site}/topup.html and pick an item.\n` +
        "2. Enter your exact **in-game name**.\n" +
        "3. Pay with QRIS using the exact amount shown.\n" +
        "4. Upload your payment proof. Items arrive after staff check it.\n\n" +
        `Full guide: <#${CH.topup}> • Problems? \`/order\` or \`/ticket\``,
    }],
  });
}

async function cmdCodes() {
  const { data } = await sb
    .from("redeem_codes")
    .select("code,product,expires_at,note")
    .eq("status", "live")
    .order("created_at", { ascending: false })
    .limit(15);
  const now = Date.now();
  const live = (data ?? []).filter((c: any) => !c.expires_at || new Date(c.expires_at).getTime() > now);
  if (!live.length) return eph({ content: "🌙 No active codes right now. Watch <#1580861049899458640> for the next drop!" });
  const lines = live.map((c: any) => {
    const exp = c.expires_at ? `ends <t:${Math.floor(new Date(c.expires_at).getTime() / 1000)}:R>` : "no expiry";
    return `🎁 \`${c.code}\` • ${c.note || c.product} • ${exp}`;
  });
  return eph({
    embeds: [{
      title: "🎁 Active redeem codes",
      color: PINK,
      description: lines.join("\n") + "\n\nUse in-game: `/redeem <code>`",
    }],
  });
}

const STATUS: Record<string, string> = {
  waiting_proof: "⏳ Waiting for payment proof",
  pending: "🔎 Being checked by staff",
  sent: "✅ Sent to your account",
  rejected: "❌ Rejected (contact staff)",
  failed: "⚠️ Failed to deliver (staff will fix it)",
};

async function cmdOrder(i: any) {
  const raw = String(i.data.options?.find((o: any) => o.name === "id")?.value ?? "").trim().toUpperCase();
  const id = raw.startsWith("EV-") ? raw : `EV-${raw}`;
  if (!/^EV-[A-Z0-9]{4,12}$/.test(id)) return eph({ content: "Order number looks like `EV-ABC123`." });
  let { data } = await sb.from("orders").select("id,item_name,status,created_at,units").eq("id", id).maybeSingle();
  if (!data) {
    const r = await sb.from("orders").select("id,item_name,status,created_at,units").contains("units", [{ id }]).limit(1);
    data = r.data?.[0] ?? null;
  }
  if (!data) return eph({ content: `I couldn't find order \`${id}\`. Check the number, or open a \`/ticket\`.` });
  return eph({
    embeds: [{
      title: `🧾 Order ${data.id}`,
      color: data.status === "sent" ? 0x7cc576 : LAVENDER,
      fields: [
        { name: "Item", value: String(data.item_name ?? "-").slice(0, 200), inline: true },
        { name: "Status", value: STATUS[data.status] ?? data.status, inline: true },
        { name: "Created", value: `<t:${Math.floor(new Date(data.created_at).getTime() / 1000)}:f>`, inline: false },
      ],
    }],
  });
}

function cmdRoles(i: any) {
  return eph({
    content:
      `🎭 Pick your roles here: https://discord.com/channels/${i.guild_id}/customize-community\n` +
      "(or tap the server name > **Channels & Roles**)",
  });
}

function cmdHelp() {
  return eph({
    embeds: [{
      title: "🌸 Evanthe bot commands",
      color: PINK,
      description:
        "`/ip` server address\n`/status` who's online\n`/links` website, top up, tutorial\n" +
        "`/rules` short rules\n`/topup` how to top up\n`/codes` active redeem codes\n" +
        "`/order` check a top up order\n`/playtime` who played the longest\n`/starfall` days left on a Starfall membership\n`/ticket` talk to staff privately\n`/roles` pick your roles\n\n" +
        "**Staff**: `/say`, `/purge`, `/slowmode`, `/welcome-test`",
    }],
  });
}

// ---------- Waktu main ----------

const hidden = (n: string | null) => !n || n.toLowerCase().includes("ziell");

function fmtTicks(t: number): string {
  const m = Math.floor(Math.max(0, t) / 20 / 60);
  const h = Math.floor(m / 60);
  return h ? `${h}h ${m % 60}m` : `${m}m`;
}

// Tanggal mulai minggu (Senin) / bulan, dalam WIB
function periodStart(period: string): string | null {
  if (period !== "week" && period !== "month") return null;
  const w = new Date(Date.now() + 7 * 3600e3);
  if (period === "month") return w.toISOString().slice(0, 8) + "01";
  const back = (w.getUTCDay() + 6) % 7;
  return new Date(w.getTime() - back * 864e5).toISOString().slice(0, 10);
}

// withHidden: true hanya untuk cek pribadi (balasan ephemeral), leaderboard publik tetap menyembunyikan
async function topPlaytime(since: string | null, withHidden = false) {
  const { data, error } = await sb.rpc("playtime_top", { p_since: since, p_limit: 100 });
  if (error) throw error;
  return ((data ?? []) as { name: string | null; ticks: number }[]).filter((r) => r.name && (withHidden || !hidden(r.name)));
}

async function cmdPlaytime(i: any) {
  const opt = (n: string) => i.data.options?.find((o: any) => o.name === n)?.value;
  const period = String(opt("period") ?? "all");
  const player = String(opt("player") ?? "").trim();
  return deferred(i, async () => {
    const { data: first } = await sb.from("playtime_players").select("first_seen, updated_at").order("first_seen").limit(1);
    if (!first?.length) return { content: "🌙 Playtime isn't tracked yet. Check back in a few minutes!" };
    const trackedSince = first[0].first_seen as string;
    const { data: last } = await sb.from("playtime_players").select("updated_at").order("updated_at", { ascending: false }).limit(1);
    const updated = last?.[0]?.updated_at ? `<t:${Math.floor(new Date(last[0].updated_at).getTime() / 1000)}:R>` : "";

    if (player) {
      const [all, week, month] = await Promise.all([topPlaytime(null, true), topPlaytime(periodStart("week"), true), topPlaytime(periodStart("month"), true)]);
      const found = all.find((r) => r.name!.toLowerCase() === player.toLowerCase());
      if (!found) return { content: `I couldn't find **${player.slice(0, 32)}** on Evanthe. Check the in-game name.` };
      const name = found.name!;
      const ranked = hidden(name) ? all : all.filter((r) => !hidden(r.name));
      const idx = ranked.findIndex((r) => r.name === name);
      const of = (list: typeof all) => list.find((r) => r.name === name)?.ticks ?? 0;
      return {
        embeds: [{
          title: `⏱️ ${name}'s playtime`,
          color: LAVENDER,
          fields: [
            { name: "All time", value: `${fmtTicks(found.ticks)} (#${idx + 1})`, inline: true },
            { name: "This month", value: fmtTicks(of(month)), inline: true },
            { name: "This week", value: fmtTicks(of(week)), inline: true },
          ],
          footer: { text: "Evanthe • only you can see this • updates every 10 minutes" },
        }],
      };
    }

    const since = periodStart(period);
    const rows = (await topPlaytime(since)).filter((r) => r.ticks > 0).slice(0, 10);
    const label = period === "week" ? "this week" : period === "month" ? "this month" : "all time";
    const medal = ["🥇", "🥈", "🥉"];
    const lines = rows.map((r, n) => `${medal[n] ?? `\`${n + 1}.\``} **${r.name!.replace(/[*_`~|>\\]/g, "\\$&")}** • ${fmtTicks(r.ticks)}`);
    let note = "";
    if (since && since < trackedSince) {
      note = `\n\n-# Weekly and monthly time is counted from <t:${Math.floor(new Date(trackedSince + "T00:00:00+07:00").getTime() / 1000)}:D>.`;
    }
    return {
      embeds: [{
        title: `⏱️ Longest playtime • ${label}`,
        color: PINK,
        description: (lines.length ? lines.join("\n") : "Nobody has played yet in this period. Be the first! 🌸") +
          (updated ? `\n\nLast update ${updated}` : "") + note,
        footer: { text: "Evanthe • /playtime player:<name> to check yourself" },
      }],
    };
  }, !!player);
}

// ---------- Starfall ----------
// Dibaca dari file server yang sama dengan mod: starfall.json (website + /starfall give) dan
// starfall-manual.json (salinan /starfall give + daftar id yang dicabut lewat /starfall revoke).

type SfPass = { id: string; nick: string; start: string; end: string };

async function sfFile(name: string): Promise<any> {
  const key = Deno.env.get("PANEL_KEY");
  if (!key) throw new Error("PANEL_KEY belum diisi di Supabase");
  const base = (Deno.env.get("PANEL_URL") || "panel.arqonara.com").replace(/^(https?:\/\/)?/, "https://").replace(/\/$/, "");
  const sid = Deno.env.get("PANEL_SERVER") || "6a929837";
  const r = await fetch(`${base}/api/client/servers/${sid}/files/contents?file=${encodeURIComponent("/world/ziellskills/" + name)}`, {
    headers: { Authorization: `Bearer ${key}`, Accept: "application/json" },
    signal: AbortSignal.timeout(15000),
  });
  if (r.status === 404) return {};
  if (!r.ok) throw new Error(`${name}: HTTP ${r.status}`);
  return JSON.parse(await r.text());
}

// Hak yang masih aktif atau belum mulai. Nama Bedrock (.Nama) juga ketemu tanpa titik.
function sfPasses(main: any, manual: any, player: string, today: string): SfPass[] {
  const revoked = new Set<string>(manual.revoked ?? []);
  const byId = new Map<string, SfPass>();
  for (const p of [...(manual.passes ?? []), ...(main.passes ?? [])]) byId.set(p.id, p);
  const live = [...byId.values()].filter((p) => !revoked.has(p.id) && p.end >= today);
  const of = (n: string) => live.filter((p) => p.nick.toLowerCase() === n).sort((a, b) => a.start.localeCompare(b.start));
  const exact = of(player.toLowerCase());
  return exact.length ? exact : of("." + player.toLowerCase());
}

// Jumlah hari dari a sampai b, dua-duanya dihitung
const sfDays = (a: string, b: string) => Math.round((Date.parse(b) - Date.parse(a)) / 864e5) + 1;

async function cmdStarfall(i: any) {
  const player = String(i.data.options?.find((o: any) => o.name === "player")?.value ?? "").trim();
  if (!/^[A-Za-z0-9_.]{3,17}$/.test(player)) return eph({ content: "That doesn't look like a Minecraft name." });
  return deferred(i, async () => {
    const [main, manual] = await Promise.all([sfFile("starfall.json"), sfFile("starfall-manual.json")]);
    const today = new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10);
    const passes = sfPasses(main, manual, player, today);
    if (!passes.length) {
      const a = await addr();
      return { content: `🌙 **${player.replace(/_/g, "\\_")}** has no active Starfall membership. Get one at ${a.site}/topup.html` };
    }
    const left = passes.reduce((n, p) => n + sfDays(p.start > today ? p.start : today, p.end), 0);
    const end = passes[passes.length - 1].end;
    const active = passes[0].start <= today;
    return {
      embeds: [{
        title: `🌠 ${passes[0].nick}'s Starfall`,
        color: PINK,
        fields: [
          { name: "Days left", value: `**${left}** day${left === 1 ? "" : "s"}`, inline: true },
          { name: active ? "Status" : "Starts", value: active ? "✅ Active" : passes[0].start, inline: true },
          { name: "Last day", value: `${end} (WIB)`, inline: true },
        ],
        footer: { text: "Evanthe • only you can see this • today counts as a day" },
      }],
    };
  });
}

async function cmdSay(i: any) {
  const text = String(i.data.options?.find((o: any) => o.name === "text")?.value ?? "");
  const target = String(i.data.options?.find((o: any) => o.name === "channel")?.value ?? i.channel_id);
  return deferred(i, async () => {
    const r = await dc("POST", `/channels/${target}/messages`, { content: text.replace(/\\n/g, "\n"), allowed_mentions: { parse: [] } });
    return r.ok ? `Sent in <#${target}> ✅` : `Could not send (${r.status}). Does the bot have access to that channel?`;
  });
}

async function cmdPurge(i: any) {
  const n = Number(i.data.options?.find((o: any) => o.name === "amount")?.value ?? 0);
  return deferred(i, async () => {
    const r = await dc("GET", `/channels/${i.channel_id}/messages?limit=${Math.min(100, Math.max(2, n))}`);
    if (!r.ok) return "Could not read messages.";
    const msgs: any[] = await r.json();
    const cutoff = Date.now() - 13.9 * 864e5;
    const ids = msgs.filter((m) => new Date(m.timestamp).getTime() > cutoff && !m.pinned).map((m) => m.id);
    if (ids.length < 2) return "Nothing to delete (messages older than 14 days or pinned are skipped).";
    const d = await dc("POST", `/channels/${i.channel_id}/messages/bulk-delete`, { messages: ids });
    return d.ok ? `🧹 Deleted ${ids.length} messages.` : `Could not delete (${d.status}). The bot needs Manage Messages.`;
  });
}

async function cmdSlowmode(i: any) {
  const s = Number(i.data.options?.find((o: any) => o.name === "seconds")?.value ?? 0);
  return deferred(i, async () => {
    const r = await dc("PATCH", `/channels/${i.channel_id}`, { rate_limit_per_user: s });
    return r.ok ? (s ? `🐢 Slowmode set to ${s}s.` : "Slowmode off.") : `Could not change slowmode (${r.status}).`;
  });
}

async function cmdWelcomeTest(i: any) {
  return deferred(i, async () => {
    const keys = ["welcome_title", "welcome_text", "welcome_image_url", "welcome_color", "welcome_thumb"];
    const { data } = await sb.from("discord_settings").select("key,value").in("key", keys);
    const s: Record<string, string> = {};
    for (const r of data ?? []) s[r.key] = r.value;
    const u = i.member.user;
    const name = i.member.nick || u.global_name || u.username;
    const fill = (t: string) =>
      t.replaceAll("{user}", `<@${u.id}>`).replaceAll("{name}", name).replaceAll("{username}", u.username)
        .replaceAll("{server}", "Evanthe").replaceAll("{count}", "42");
    const embed: any = {
      title: fill(s.welcome_title ?? "Welcome to Evanthe, {name}! 🌸"),
      description: fill(s.welcome_text ?? "Hey {user}, glad you're here!"),
      color: Number(s.welcome_color) || PINK,
      footer: { text: "Preview • only you can see this" },
    };
    if (s.welcome_thumb !== "0") {
      embed.thumbnail = {
        url: u.avatar ? `https://cdn.discordapp.com/avatars/${u.id}/${u.avatar}.png?size=256` : "https://cdn.discordapp.com/embed/avatars/0.png",
      };
    }
    if (s.welcome_image_url) embed.image = { url: s.welcome_image_url };
    return { embeds: [embed] };
  });
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return new Response("ok");
  const sig = req.headers.get("x-signature-ed25519");
  const ts = req.headers.get("x-signature-timestamp");
  const raw = await req.text();
  if (!sig || !ts) return new Response("bad request", { status: 401 });
  let valid = false;
  try {
    valid = nacl.sign.detached.verify(new TextEncoder().encode(ts + raw), hex(sig), hex(PUBLIC_KEY));
  } catch (_) {
    valid = false;
  }
  if (!valid) return new Response("invalid request signature", { status: 401 });

  const i = JSON.parse(raw);
  if (i.type === 1) return json({ type: 1 });

  if (!BOT_TOKEN) return eph({ content: "The bot isn't fully set up yet." });

  // Slash command
  if (i.type === 2) {
    const name: string = i.data?.name ?? "";
    try {
      switch (name) {
        case "ip": return await cmdIp();
        case "status": return await cmdStatus(i);
        case "links": return await cmdLinks();
        case "rules": return cmdRules();
        case "topup": return await cmdTopup();
        case "codes": return await cmdCodes();
        case "order": return await cmdOrder(i);
        case "roles": return cmdRoles(i);
        case "help": return cmdHelp();
        case "playtime": return await cmdPlaytime(i);
        case "starfall": return await cmdStarfall(i);
        case "ticket":
          if (!i.guild_id || !i.member) return eph({ content: "Use this inside the Evanthe server." });
          return deferred(i, () => openTicket(i));
        case "say": return await cmdSay(i);
        case "purge": return await cmdPurge(i);
        case "slowmode": return await cmdSlowmode(i);
        case "welcome-test": return await cmdWelcomeTest(i);
      }
    } catch (e) {
      console.error(e);
      return eph({ content: "Something went wrong. Please try again." });
    }
    return eph({ content: "Unknown command." });
  }

  // Tombol
  if (i.type === 3) {
    if (!i.guild_id || !i.member) return eph({ content: "This button only works inside the server." });
    const id: string = i.data?.custom_id ?? "";
    if (id.startsWith("role:")) return deferred(i, () => toggleRole(i, id.slice(5)));
    if (id === "ticket:open") return deferred(i, () => openTicket(i));
    if (id === "ticket:close") return await closeTicket(i);
  }
  return eph({ content: "Unknown action." });
});
