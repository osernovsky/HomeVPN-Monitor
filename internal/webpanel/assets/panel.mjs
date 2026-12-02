import {
  availability, availabilityText, availabilityTone, defaultDirection, numberText,
  refreshMS, scoreText, serializeRefresh, snapshotRatings, states, visibleNodes, weeklyMinimumChecks,
} from "./model.mjs";
import { initializeSettings, nodeCopyButton } from "./settings.mjs";

const byID = id => document.getElementById(id);
const controls = Object.fromEntries(["search", "transport", "security", "state", "sort", "direction", "refresh"].map(id => [id, byID(id)]));
const headers = [...document.querySelectorAll("button[data-sort]")];
const table = byID("rows");
const transportNames = { raw: "RAW", xhttp: "XHTTP", grpc: "gRPC", ws: "WebSocket", other: "Другой транспорт" };
const securityNames = { reality: "Reality", tls: "TLS", none: "Без TLS", other: "Другая защита" };
const periods = [["1h", "1 ч"], ["24h", "24 ч"], ["7d", "7 д"]];
const dateBrief = new Intl.DateTimeFormat("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const dateFull = new Intl.DateTimeFormat("ru-RU", { dateStyle: "long", timeStyle: "medium" });
const sort = { field: controls.sort.value, direction: defaultDirection(controls.sort.value) };
let current;
let ratings;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function dateNode(value) {
  const date = new Date(value);
  const time = element("time", "", dateBrief.format(date));
  time.dateTime = value;
  time.title = dateFull.format(date);
  return time;
}

function duration(ms) {
  const seconds = Math.round(ms / 1000);
  if (!Number.isFinite(seconds) || seconds < 1) return `${numberText(ms)} мс`;
  const minutes = Math.floor(seconds / 60);
  const remainder = seconds % 60;
  if (minutes === 0) return `${remainder} с`;
  if (remainder === 0) return `${minutes} мин`;
  return `${minutes} мин ${remainder} с`;
}

function setFreshness(text, tone, detail = "") {
  const label = byID("freshness-text");
  label.textContent = text;
  label.title = detail;
  byID("freshness-dot").dataset.tone = tone;
}

function renderFreshness(snapshot) {
  const { active, unknown, stale } = snapshot.summary;
  if (active === 0) {
    setFreshness("Нет активных узлов", "neutral");
  } else if (active === unknown) {
    setFreshness("Нет измерений", "neutral");
  } else if (stale > 0) {
    setFreshness(stale === active - unknown ? "Данные устарели" : "Есть устаревшие данные", "warning");
  } else {
    setFreshness("Данные актуальны", "success");
  }
}

function renderSnapshot(snapshot) {
  current = snapshot;
  ratings = snapshotRatings(snapshot.nodes);
  const summary = snapshot.summary;
  byID("total").textContent = numberText(summary.active);
  byID("successes").textContent = numberText(summary.success);
  byID("failures").textContent = numberText(summary.failure);
  byID("unsupported").textContent = numberText(summary.unsupported);
  byID("target").textContent = snapshot.target;
  byID("interval").textContent = duration(snapshot.interval_ms);
  byID("updated").replaceChildren(dateNode(new Date().toISOString()));
  renderFreshness(snapshot);
  renderRows();
}

function renderRows() {
  if (!current) return;
  const rows = visibleNodes(current.nodes, {
    query: controls.search.value,
    transport: controls.transport.value,
    security: controls.security.value,
    state: controls.state.value,
  }, sort, ratings);
  byID("result-count").textContent = rows.length < current.nodes.length ? `Показано ${rows.length} из ${current.nodes.length}` : "";
  if (!rows.length) {
    showEmpty(current.nodes.length ? "По заданным фильтрам ничего не найдено" : "В подписке нет активных узлов");
    return;
  }
  const fragment = document.createDocumentFragment();
  for (const node of rows) fragment.append(renderRow(node));
  table.replaceChildren(fragment);
}

function renderRow(node) {
  const state = Object.hasOwn(states, node.state) ? states[node.state] : states.unknown;
  const row = element("tr");
  row.dataset.state = node.state;
  const cell = element("td", "node-cell");
  const content = element("div", "node-content");
  const dot = element("span", "dot");
  dot.dataset.tone = state.tone;
  dot.setAttribute("aria-hidden", "true");
  const lines = element("div", "node-lines");
  const name = element("span", "node-name", node.name || "Без названия");
  name.title = name.textContent;
  const transport = Object.hasOwn(transportNames, node.transport) ? transportNames[node.transport] : transportNames.other;
  const security = Object.hasOwn(securityNames, node.security) ? securityNames[node.security] : securityNames.other;
  const protocol = `${transport} / ${security}`;
  const meta = element("span", "node-meta");
  meta.title = `${protocol} · ${state.label}`;
  const outcome = element("span", "node-outcome");
  if (state.short) {
    const compact = element("span", "compact-outcome", state.short);
    compact.setAttribute("aria-label", state.label);
    outcome.append(element("span", "full-outcome", state.label), compact);
  } else {
    outcome.textContent = state.label;
  }
  const protocolLabel = element("span", "node-protocol");
  if (node.transport === "ws") {
    protocolLabel.append(element("span", "full-protocol", protocol), element("span", "compact-protocol", `WS / ${security}`));
  } else {
    protocolLabel.textContent = protocol;
  }
  meta.append(protocolLabel, outcome);
  const title = element("span", "node-title");
  title.append(name, nodeCopyButton(node.id));
  lines.append(title, meta);
  content.append(dot, lines);
  cell.append(content);
  row.append(cell, latencyCell(node.average_latency_1h_ms));
  for (const [period] of periods) row.append(availabilityCell(node.windows[period]));
  const checked = element("td", "checked-time");
  if (node.last_checked_at) {
    checked.append(dateNode(node.last_checked_at));
  } else {
    checked.textContent = "—";
  }
  if (node.stale) checked.append(element("span", "stale-label", "Устарело"));
  row.append(checked, reliabilityCell(node));
  return row;
}

function latencyCell(value) {
  return element("td", `number${Number.isFinite(value) ? "" : " text-muted"}`, numberText(value));
}

function availabilityCell(window) {
  const value = availability(window);
  const shown = availabilityText(value);
  const count = window?.valid ?? 0;
  const cell = element("td", `number text-${availabilityTone(value)}`, shown);
  const detail = `Валидных проверок: ${numberText(count)}`;
  cell.title = `Доступность: ${shown}\n${detail}`;
  cell.setAttribute("aria-label", `Доступность: ${shown}. ${detail}.`);
  if (count > 0) cell.append(element("span", "metric-count", `${numberText(count)} пров.`));
  return cell;
}

function reliabilityCell(node) {
  const { base, score, penalty, preliminary, reference, reason } = ratings.get(node);
  const shown = scoreText(score);
  const cell = element("td", `number reliability${score === null ? " text-muted" : ""}`, shown);
  const latency = node.average_latency_1h_ms;
  const detail = [
    `Базовая надёжность: ${scoreText(base)}`,
    `Средняя задержка за час: ${Number.isFinite(latency) ? `${numberText(latency)} мс` : "—"}`,
    `Успешных измерений: ${numberText(node.successful_1h)}`,
  ];
  if (reference) detail.push(`Диапазон задержек: ${numberText(reference.min)}–${numberText(reference.max)} мс`);
  if (penalty !== null) detail.push(`Штраф: ${penalty === 0 ? "0" : `−${numberText(penalty)}`}`);
  detail.push(`Итоговый рейтинг: ${shown}`);
  if (reason) detail.push(base === 100 ? `Недостаточно актуальных данных для оценки задержки. ${reason}` : reason);
  if (preliminary) {
    detail.push(`Предварительная оценка. Есть пустое окно или за 7 д меньше ${weeklyMinimumChecks} валидных проверок`);
    cell.append(element("span", "metric-count preliminary", "Предв."));
  }
  cell.title = detail.join("\n");
  cell.setAttribute("aria-label", detail.join(". "));
  return cell;
}

function showEmpty(message) {
  const row = element("tr");
  const cell = element("td", "empty", message);
  cell.colSpan = 7;
  row.append(cell);
  table.replaceChildren(row);
}

function updateSort(field, toggle) {
  const reverse = sort.direction === "ascending" ? "descending" : "ascending";
  sort.direction = field === sort.field && toggle ? reverse : defaultDirection(field);
  sort.field = field;
  controls.sort.value = sort.field;
  const ascending = sort.direction === "ascending";
  const direction = ascending ? "по возрастанию" : "по убыванию";
  controls.direction.textContent = sort.field === "name" ? (ascending ? "А–Я" : "Я–А") : (ascending ? "Возр." : "Убыв.");
  controls.direction.title = `Сейчас ${direction}`;
  controls.direction.setAttribute("aria-label", `Изменить направление сортировки. Сейчас ${direction}`);
  for (const button of headers) {
    if (button.dataset.sort === sort.field) {
      button.parentElement.setAttribute("aria-sort", sort.direction);
    } else {
      button.parentElement.removeAttribute("aria-sort");
    }
  }
  renderRows();
}

async function fetchSnapshot() {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch("/api/snapshot", { cache: "no-store", signal: controller.signal });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error_category);
    if (!data?.summary || !Array.isArray(data.nodes) || !Number.isFinite(Date.parse(data.generated_at))) {
      throw new Error("snapshot_unavailable");
    }
    return data;
  } finally {
    clearTimeout(timeout);
  }
}

function showRefreshError(error) {
  const busy = error.message === "storage_busy" || error.message === "snapshot_busy";
  const label = busy ? "База занята" : "Обновление недоступно";
  setFreshness(label, "warning", current ? "Показан последний полученный снимок" : "Ожидание следующего обновления");
  if (!current) showEmpty("Данные пока недоступны");
}

const refresh = serializeRefresh(fetchSnapshot, renderSnapshot, showRefreshError);
function requestRefresh() {
  controls.refresh.disabled = true;
  return refresh().finally(() => { controls.refresh.disabled = false; });
}

function refreshAfterChange() {
  if (controls.refresh.disabled) {
    void requestRefresh().then(requestRefresh);
  } else {
    void requestRefresh();
  }
}

controls.search.addEventListener("input", renderRows);
for (const filter of [controls.transport, controls.security, controls.state]) filter.addEventListener("change", renderRows);
controls.sort.addEventListener("change", () => updateSort(controls.sort.value, false));
controls.direction.addEventListener("click", () => updateSort(sort.field, true));
controls.refresh.addEventListener("click", requestRefresh);
for (const button of headers) button.addEventListener("click", () => updateSort(button.dataset.sort, true));
byID("refresh-period").textContent = duration(refreshMS);
updateSort(sort.field, false);
initializeSettings(refreshAfterChange);
requestRefresh();
setInterval(requestRefresh, refreshMS);
