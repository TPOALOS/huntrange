"use strict";
const main = document.getElementById("main");
const EXAMPLE = `title: Failed SSH logins from one address
id: 11111111-1111-4111-8111-111111111111
logsource:
  product: linux
  service: auth
detection:
  selection:
    EventType: ssh_failed_password
  timeframe: 5m
  condition: selection | count() by SrcIp > 10
level: medium
`;

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k in e) e[k] = v; else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k);
  return e;
}
async function api(path, body) {
  const opt = body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json", "X-Huntrange": "1"}, body: JSON.stringify(body)};
  const r = await fetch("/api/" + path, opt);
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || "request failed");
  return d;
}
const stars = n => "●".repeat(n) + "○".repeat(4 - n);
function fail(e) { main.prepend(el("p", {class: "bad", role: "alert"}, e.message)); }

async function home() {
  const d = await api("scenarios");
  document.getElementById("crumb").textContent = "";
  document.getElementById("score").textContent = "";
  const level = el("select", {"aria-label": "Amount of ordinary activity"}, d.levels.map(l => el("option", {value: l, selected: l === "normal"}, l)));
  main.replaceChildren(
    el("h1", {}, "Pick an incident"),
    el("p", {class: "muted"}, "Read the logs, answer the questions, then write a detection rule. Rules are graded on days you have not seen. Every case is made up, and every new case is different."),
    el("p", {}, "Background activity: ", level),
    el("ul", {class: "list"}, d.scenarios.map(s => el("li", {},
      el("span", {class: "t"}, s.title),
      el("span", {class: "muted", title: "difficulty " + s.difficulty + " of 4"}, stars(s.difficulty)),
      el("span", {class: "grow muted"}, s.best ? `best ${s.best.points}/${s.best.max}` + (s.best.rules_best === null ? "" : `, rules ${s.best.rules_best}/100`) : "not played"),
      s.best && el("button", {class: "plain", onclick: () => { location.hash = s.best.case; }}, "Open best"),
      el("button", {onclick: async () => { try { location.hash = (await api("new", {scenario: s.id, level: level.value})).id; } catch (e) { fail(e); } }}, "New case")))));
}

async function showCase(id) {
  let c = await api("case/" + id);
  document.getElementById("crumb").textContent = c.id;
  const left = el("div"), right = el("div");
  main.replaceChildren(el("h1", {}, c.title), el("p", {class: "muted"}, `${c.day}, all times UTC`), el("div", {class: "case"}, left, right));

  const qbox = el("section"), solution = el("section", {hidden: true});
  left.append(el("section", {}, el("h2", {}, "Briefing"), el("p", {}, c.briefing)), qbox);
  async function refresh() { c = await api("case/" + id); questions(); if (c.finished) showSolution(); }
  function questions() {
    document.getElementById("score").textContent = `${c.points} / ${c.max} points`;
    qbox.replaceChildren(el("h2", {}, "Questions"), ...c.questions.map(question),
      el("p", {}, c.finished ? "" : el("button", {class: "plain", onclick: async () => {
        if (confirm("Show the solution? Unanswered questions will be worth nothing.")) { await api(`case/${id}/reveal`, {}); refresh(); }
      }}, "Show the solution")));
  }
  function question(q) {
    const note = el("div", {class: "note", role: "status"});
    const box = el("div", {class: "q"}, el("div", {}, q.text));
    if (q.earned !== null) {
      box.append(el("div", {class: "note"}, `✓ ${q.answer} (${q.earned}/${q.points}) `, el("span", {class: "muted"}, q.why)));
      return box;
    }
    const input = el("input", {"aria-label": q.text, autocomplete: "off", placeholder: {ip: "203.0.113.1", time: "HH:MM", number: "0", choice: "yes / no"}[q.kind] || ""});
    box.append(el("form", {onsubmit: async ev => {
      ev.preventDefault();
      if (!input.value.trim()) return;
      try {
        const r = await api(`case/${id}/answer`, {question: q.id, text: input.value});
        if (r.correct) refresh(); else { note.className = "note bad"; note.textContent = `Not right. Now worth ${r.worth} points.`; }
      } catch (e) { note.textContent = e.message; }
    }}, input, el("button", {}, "Check"),
      !q.hint && el("button", {type: "button", class: "plain", title: "costs a third of the points", onclick: async ev => {
        const r = await api(`case/${id}/hint`, {question: q.id}); note.className = "note muted"; note.textContent = r.hint; ev.target.remove();
      }}, "Hint")), note);
    note.textContent = q.hint || `worth ${q.worth} points`;
    note.className = "note muted";
    return box;
  }

  // logs
  let file = "auth.log", timer;
  const view = el("div", {class: "log", tabIndex: 0, role: "region", "aria-label": "log lines"}), info = el("span", {class: "muted"}), more = el("button", {class: "plain", hidden: true}, "More lines");
  const find = el("input", {type: "search", placeholder: "filter: words, -exclude", "aria-label": "Filter lines"});
  const tabs = Object.keys(c.files).map(f => el("button", {class: "tab", onclick: () => { file = f; load(0); }}, `${f} (${c.files[f]})`));
  let request = 0;
  async function load(start) {
    const mine = ++request;
    tabs.forEach((t, i) => t.setAttribute("aria-pressed", String(Object.keys(c.files)[i] === file)));
    const d = await api(`case/${id}/log?` + new URLSearchParams({file, q: find.value, start}));
    if (mine !== request) return;
    const rows = d.lines.map(([n, t]) => el("div", {}, el("b", {}, String(n)), el("span", {}, t)));
    if (start) view.append(...rows); else { view.replaceChildren(...rows); view.scrollTop = 0; }
    const shown = start + d.lines.length;
    info.textContent = `${shown} of ${d.total} lines`;
    more.hidden = shown >= d.total;
    more.onclick = () => load(shown);
  }
  find.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => load(0).catch(fail), 150); });
  right.append(el("section", {}, el("h2", {}, "Logs"), el("div", {class: "bar"}, tabs), el("div", {class: "bar"}, find), view, el("div", {class: "bar"}, info, more)));

  // rules
  const key = "huntrange-rules-" + id.split("-").slice(0, -2).join("-");
  let saved = null;
  try { saved = localStorage.getItem(key); } catch (e) { /* storage is optional */ }
  const area = el("textarea", {spellcheck: false, "aria-label": "Detection rules"});
  area.value = saved || EXAMPLE;
  area.addEventListener("input", () => { try { localStorage.setItem(key, area.value); } catch (e) { /* optional */ } });
  const result = el("div", {role: "status"});
  async function go(action, render, ev) {
    ev.target.disabled = true; result.textContent = "Working…";
    try { render(await api(`case/${id}/${action}`, {rules: area.value})); } catch (e) { result.replaceChildren(el("pre", {class: "err"}, e.message)); }
    ev.target.disabled = false;
  }
  const row = (cells, tag = "td") => el("tr", {}, cells.map(x => el(tag, {}, x)));
  right.append(el("section", {}, el("h2", {}, "Detection rules"),
    el("p", {class: "muted"}, "Sigma-style YAML. Try it here as often as you like; grading runs it on three other days of this incident and two ordinary days, so a rule that names this attacker's address scores nothing."),
    area, el("div", {class: "bar"},
      el("button", {class: "plain", onclick: ev => go("try", r => result.replaceChildren(el("p", {}, `${r.total} alerts on this case`), el("div", {class: "wrap"}, el("table", {}, r.alerts.map(a =>
        el("tr", {}, el("td", {}, a.rule), el("td", {class: "m"}, `${a.file}:${a.line} ${a.text}`)))))), ev)}, "Try on this case"),
      el("button", {onclick: ev => go("rules", r => result.replaceChildren(
        el("p", {}, el("strong", {}, `${r.score} / 100`), ` — detection ${Math.round(r.detection * 100)}%, precision ${Math.round(r.precision * 100)}% (${r.true_alerts} useful alerts, ${r.false_alerts} false, ${r.clean_day_alerts} on ordinary days)`),
        el("div", {class: "wrap"}, el("table", {}, row(["Step", "Technique", "Found on"], "th"), r.steps.map(s => row([c.finished ? s.title : "step " + (r.steps.indexOf(s) + 1), c.finished ? s.technique : "—", `${s.days} of ${s.of} days`]))))), ev)}, "Grade")), result));
  async function showSolution() {
    const d = await api(`case/${id}/solution`);
    solution.hidden = false;
    solution.replaceChildren(el("h2", {}, "What happened"),
      c.revealed && el("ul", {}, d.answers.map(a => el("li", {}, a.text + " ", el("strong", {}, a.answer), " ", el("span", {class: "muted"}, a.why)))),
      el("div", {class: "wrap"}, el("table", {}, row(["Time", "Technique", "Step", "Evidence"], "th"), d.timeline.map(t => el("tr", {}, el("td", {}, t.time), el("td", {}, t.technique), el("td", {}, t.title), el("td", {class: "m"}, `${t.file}:${t.line} ${t.text}`))))));
  }
  right.append(solution);
  questions();
  await load(0);
  if (c.finished) await showSolution();
}

function route() {
  const id = decodeURIComponent(location.hash.slice(1));
  (id ? showCase(id) : home()).catch(e => main.replaceChildren(el("p", {class: "bad", role: "alert"}, e.message), el("a", {href: "#"}, "Back to the list")));
}
window.addEventListener("hashchange", route);
route();
