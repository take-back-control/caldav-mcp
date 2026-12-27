const source = (data) => data;
const DAY = 86400000, HOUR = 44, FIRST_PAGE = 30;
const state = { args: {}, events: null, mode: "agenda", page: 0, days: FIRST_PAGE, open: null };
const fmt = (options) => new Intl.DateTimeFormat(host.locale, options);
const zone = () => host.timeZone;
const keyOf = (date) => new Intl.DateTimeFormat("en-CA", { timeZone: zone(), year: "numeric", month: "2-digit", day: "2-digit" }).format(date);
const dayDate = (key) => new Date(key + "T12:00:00Z");
const addDays = (key, n) => new Date(dayDate(key).getTime() + n * DAY).toISOString().slice(0, 10);
const label = (key, options) => fmt({ timeZone: "UTC", ...options }).format(dayDate(key));
const isDay = (text) => /^\d{4}-\d\d-\d\d$/.test(text || "");
const clock = (date) => fmt({ timeZone: zone(), hour: "numeric", minute: "2-digit" }).format(date);
function minutes(date) {
  const parts = new Intl.DateTimeFormat("en-GB", { timeZone: zone(), hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(date);
  const get = (type) => Number(parts.find((p) => p.type === type).value);
  return get("hour") * 60 + get("minute");
}
/** One entry per event and day. `null` days mean that the time is not readable. */
function place(event, id) {
  const base = { event, id };
  if (event.all_day || isDay(event.start)) {
    if (!isDay(event.start)) return [{ ...base, day: null }];
    const last = isDay(event.end) && event.end > event.start ? addDays(event.end, -1) : event.start;
    const out = [];
    for (let day = event.start; day <= last && out.length < 370; day = addDays(day, 1)) out.push({ ...base, day, allDay: true });
    return out;
  }
  const from = /[zZ]|[+-]\d\d:\d\d$/.test(event.start || "") ? new Date(event.start) : new Date(NaN);
  if (isNaN(from)) return [{ ...base, day: null }];
  let to = new Date(event.end || event.start);
  if (isNaN(to) || to < from) to = from;
  const out = [], firstDay = keyOf(from), lastDay = keyOf(to > from ? new Date(to - 1) : to);
  for (let day = firstDay; day <= lastDay && out.length < 370; day = addDays(day, 1)) {
    const a = day === firstDay ? minutes(from) : 0, z = day === lastDay ? minutes(to) || (to > from ? 1440 : 0) : 1440;
    out.push({ ...base, day, a, z: Math.max(z, a), from, to, allDay: a === 0 && z === 1440 });
  }
  return out;
}
const kind = (e) => [e.status?.toLowerCase() === "cancelled" && "cancelled", e.status?.toLowerCase() === "tentative" && "tentative", e.transparency?.toUpperCase() === "TRANSPARENT" && "free"].filter(Boolean).join(" ");
const title = (e) => e.summary || "No title";
const mailbox = (text) => String(text).replace(/^mailto:/i, "");
function when(item) {
  if (item.day === null) {
    const raw = /^(\d{4})-?(\d\d)-?(\d\d)T(\d\d):?(\d\d)/.exec(item.event.start || "");
    return raw ? `${raw[1]}-${raw[2]}-${raw[3]} ${raw[4]}:${raw[5]}` : item.event.start || "No time";
  }
  if (item.allDay) return "All day";
  const starts = keyOf(item.from) === item.day, ends = item.z !== 1440 || item.to.getTime() === item.from.getTime();
  if (starts && item.to.getTime() === item.from.getTime()) return clock(item.from);
  if (!starts) return `until ${clock(item.to)}`;
  return ends || minutes(item.to) === 0 ? `${clock(item.from)} – ${clock(item.to)}` : `from ${clock(item.from)}`;
}
function links(event) {
  const found = new Map();
  for (const word of `${event.location || ""} ${event.description || ""}`.split(/[\s<>"'()]+/)) {
    const url = webLink(word.replace(/[.,;:]+$/, ""));
    if (url && !found.has(url.href)) found.set(url.href, url);
  }
  return [...found.values()].slice(0, 3);
}
function details(event) {
  const row = (name, value) => value && [h("dt", {}, name), h("dd", {}, value)];
  const notes = { cancelled: "Cancelled", tentative: "Tentative", confirmed: "Confirmed" }[event.status?.toLowerCase()];
  const urls = host.canOpenLinks ? links(event) : [];
  return h("div", { class: "more" },
    h("dl", {}, row("Place", event.location), row("Organizer", event.organizer && mailbox(event.organizer)),
      row("Invited", event.attendees?.length && event.attendees.map(mailbox).join(", ")), row("Status", notes), row("Time zone", event.timezone)),
    event.description && h("div", {}, event.description.length > 1200 ? event.description.slice(0, 1200) + "…" : event.description),
    urls.length > 0 && h("p", { class: "nav", style: { "flex-wrap": "wrap", margin: "10px 0 0" } }, urls.map((url) => h("button", { class: "btn", onclick: () => openLink(url) }, "Open " + url.hostname))));
}
function row(item) {
  const { event } = item, key = item.id + "/" + item.day, open = state.open === key;
  return [h("button", { class: "ev " + kind(event), "aria-expanded": String(open), "data-key": key, onclick: () => { state.open = open ? null : key; draw(key); } },
    h("span", { class: "t" }, when(item)),
    h("span", { class: "n" }, h("strong", {}, title(event)), event.location && h("small", {}, webLink(event.location)?.hostname || event.location))),
    open && details(event)];
}
function agenda(byDay, unknown) {
  const today = keyOf(new Date()), days = [...byDay.keys()].sort();
  return [days.slice(0, state.days).map((day) => h("section", { class: "day" + (day === today ? " today" : ""), "aria-label": label(day, { dateStyle: "full" }) },
      h("div", { class: "date" }, h("span", {}, label(day, { weekday: "short" })), h("b", {}, label(day, { day: "numeric" })), h("span", {}, label(day, { month: "short" }))),
      h("div", {}, byDay.get(day).map(row)))),
    unknown.length > 0 && h("section", { class: "day" }, h("div", { class: "date" }, h("span", {}, "Time unclear")), h("div", {}, unknown.map(row))),
    days.length > state.days && h("p", { style: { "text-align": "center", margin: "12px 0 0" } }, h("button", { class: "btn", onclick: () => { state.days += FIRST_PAGE; draw(); } }, `Show ${Math.min(FIRST_PAGE, days.length - state.days)} more days`))];
}
/** Side-by-side columns for events that overlap. */
function columns(items) {
  const sorted = [...items].sort((x, y) => x.a - y.a || y.z - x.z);
  let group = [], end = -1;
  const close = () => { const n = Math.max(0, ...group.map((i) => i.col + 1)); for (const i of group) i.of = n; group = []; };
  for (const item of sorted) {
    const z = Math.max(item.z, item.a + 25);
    if (item.a >= end) { close(); end = -1; }
    const used = new Set(group.filter((i) => Math.max(i.z, i.a + 25) > item.a).map((i) => i.col));
    item.col = 0; while (used.has(item.col)) item.col++;
    group.push(item); end = Math.max(end, z);
  }
  close();
  return sorted;
}
const span = () => (document.documentElement.clientWidth < 480 ? 1 : document.documentElement.clientWidth < 720 ? 3 : 7);
function firstDay(byDay) {
  const days = [...byDay.keys()].sort(), today = keyOf(new Date());
  return days.find((d) => d >= today) || days[0] || today;
}
function week(byDay) {
  const n = span(), from = addDays(firstDay(byDay), state.page * n), today = keyOf(new Date());
  const days = Array.from({ length: n }, (_, i) => addDays(from, i)), cols = `44px repeat(${n}, minmax(0, 1fr))`;
  const pick = (item) => { state.mode = "agenda"; state.days = Infinity; state.open = item.id + "/" + item.day; draw(state.open); };
  const block = (item, style) => h("button", { class: "block " + kind(item.event), style, title: `${title(item.event)}, ${when(item)}`, onclick: () => pick(item) }, title(item.event), style && item.z - item.a >= 50 && h("div", { class: "muted" }, when(item)));
  const scroll = h("div", { class: "scroll", tabindex: "0", "aria-label": "Hours of the day" }, h("div", { class: "grid", style: { "grid-template-columns": cols, border: "0" } },
    h("div", {}, Array.from({ length: 24 }, (_, i) => h("div", { class: "hour" }, h("span", {}, fmt({ timeZone: "UTC", hour: "numeric" }).format(new Date(Date.UTC(2026, 0, 1, i))))))),
    days.map((day) => h("div", { class: "col" }, columns((byDay.get(day) || []).filter((i) => !i.allDay)).map((item) => block(item, {
      top: (item.a / 60) * HOUR + "px", height: Math.max(20, ((item.z - item.a) / 60) * HOUR - 2) + "px", left: `calc(${(item.col / item.of) * 100}% + 1px)`, width: `calc(${100 / item.of}% - 3px)` })),
      day === today && h("div", { class: "nowline", style: { top: (minutes(new Date()) / 60) * HOUR + "px" } })))));
  const early = Math.min(8 * 60, ...days.flatMap((d) => (byDay.get(d) || []).filter((i) => !i.allDay && keyOf(i.from) === d).map((i) => i.a)));
  requestAnimationFrame(() => { scroll.scrollTop = Math.max(0, (early / 60) * HOUR - 12); });
  const all = [...byDay.keys()].sort();
  return { from, to: days[n - 1], back: all.some((d) => d < from), next: all.some((d) => d > days[n - 1]), nodes: [h("div", { class: "grid", style: { "grid-template-columns": cols } }, h("div", {}),
    days.map((day) => h("div", { class: "gh" + (day === today ? " today" : "") }, label(day, { weekday: "short" }) + " ", h("b", {}, label(day, { day: "numeric" })))), h("div", {}),
    days.map((day) => h("div", { class: "ad" }, (byDay.get(day) || []).filter((i) => i.allDay).map((item) => block(item))))), scroll] };
}
const range = (a, z) => fmt({ timeZone: "UTC", day: "numeric", month: "short", year: "numeric" }).formatRange(dayDate(a), dayDate(z));
function draw(focus) {
  if (!state.events) return;
  const byDay = new Map(), unknown = [];
  for (const item of state.items) {
    if (item.day === null) unknown.push(item);
    else byDay.has(item.day) ? byDay.get(item.day).push(item) : byDay.set(item.day, [item]);
  }
  for (const list of byDay.values()) list.sort((x, y) => (y.allDay ? 1 : 0) - (x.allDay ? 1 : 0) || x.a - y.a);
  const days = [...byDay.keys()].sort(), count = state.events.length, busy = state.busy;
  if (!count) return show(h("p", { class: "note" }, busy ? "Free the whole time." : state.args.query ? "No matching events in this period." : "No events in this period."));
  const grid = state.mode === "week" && days.length ? week(byDay) : null;
  const heading = grid ? range(grid.from, grid.to) : days.length ? range(days[0], days[days.length - 1]) : "Events";
  const mode = (id, text) => h("button", { "aria-pressed": String(state.mode === id), "data-key": id, onclick: () => { state.mode = id; state.page = 0; state.open = null; draw(id); } }, text);
  const turn = (step, text, sign, on) => h("button", { class: "btn", "aria-label": text, "data-key": text, disabled: !on, onclick: () => { state.page += step; draw(text); } }, sign);
  show(h("header", { class: "top" }, h("div", {}, h("h1", {}, heading), h("span", { class: "muted" }, `${count} ${busy ? "busy time" : "event"}${count === 1 ? "" : "s"}`)),
    h("div", { class: "nav" }, grid && [turn(-1, "Earlier", "‹", grid.back), turn(1, "Later", "›", grid.next)],
      h("div", { class: "seg", role: "group", "aria-label": "View" }, mode("agenda", "List"), mode("week", "Calendar")))),
    ...(grid ? grid.nodes : agenda(byDay, unknown).flat().filter(Boolean)));
  if (focus) app.querySelector(`[data-key="${CSS.escape(focus)}"]`)?.focus();
}
const lay = () => { state.items = state.events.flatMap((event, id) => place(event, id)); };
let width = 0;
addEventListener("resize", () => { if (state.mode === "week" && span() !== width) { width = span(); state.page = 0; draw(); } });
start({
  name: "calendar",
  input: (args) => { state.args = args; },
  result: (answer) => { const data = source(answer); state.busy = Array.isArray(data.intervals); state.events = data.events || data.intervals || (data.event ? [data.event] : []); lay(); draw(); },
  redraw: () => { if (state.events) { lay(); draw(); } },
});
