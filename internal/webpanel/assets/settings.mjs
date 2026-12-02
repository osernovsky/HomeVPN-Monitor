import { numberText } from "./model.mjs";

const byID = id => document.getElementById(id);
const dateFormat = new Intl.DateTimeFormat("ru-RU", { dateStyle: "short", timeStyle: "short" });
const messages = Object.freeze({
  invalid_url: "Введите корректный HTTPS-адрес без логина, пароля и фрагмента.",
  config_invalid: "Проверьте диапазоны чисел и заполните HTTPS-адреса.",
  config_conflict: "Настройки изменились в другой вкладке. Откройте настройки заново.",
  config_busy: "Настройки сохраняются в другой вкладке. Повторите попытку.",
  config_missing: "Файл настроек недоступен. Планировщик сохраняет последний применённый набор.",
  config_permissions: "Проверьте права на каталог и файл настроек.",
  config_io: "Не удалось прочитать или сохранить настройки.",
  import_in_progress: "Обновление подписки уже выполняется.",
  concurrent_subscription_refresh: "Другая операция уже обновила подписку. Повторите попытку.",
  storage_migration_required: "Для импорта требуется обновить схему SQLite.",
  storage_busy: "База занята. Повторите попытку.",
  storage_missing: "База ещё не создана.",
  storage_not_found: "Подписка отсутствует.",
  subscription_url_required: "Сначала укажите URL подписки.",
  node_not_found: "Узел больше не входит в активную подписку.",
  timeout: "Истекло время операции.",
  cancelled: "Операция отменена.",
  tls: "Сертификат HTTPS не прошёл проверку.",
  network: "Сервер подписки недоступен.",
  redirect: "Сервер вернул недопустимое перенаправление.",
  http_status: "Сервер подписки вернул ошибку.",
  empty_response: "Сервер вернул пустую подписку.",
  response_too_large: "Размер подписки превышает допустимый.",
  invalid_format: "Формат подписки не распознан.",
  invalid_entries: "В подписке есть некорректные записи.",
  no_usable_vless: "В подписке нет пригодных для мониторинга конфигураций VLESS.",
  xray_path_required: "Укажите ядро Xray для проверки совместимости.",
  xray_missing: "Ядро Xray недоступно.",
  xray_health: "Контрольная проверка ядра Xray не прошла.",
  xray_start: "Не удалось запустить Xray для проверки.",
  xray_temporary_files: "Не удалось подготовить или убрать временные файлы Xray.",
  address_blocked: "Адрес запрещён политикой безопасности. Состав подписки сохранён.",
  address_unresolved: "Не удалось подтвердить адрес назначения. Состав подписки сохранён.",
  xray_validation: "Совместимость не подтверждена. Состав подписки сохранён.",
  xray_validation_timeout: "Истекло время проверки совместимости Xray.",
  xray_changed: "Ядро Xray изменилось или не совпадает с планировщиком.",
  forbidden_request: "Запрос отклонён. Обновите страницу и повторите действие.",
});

function message(code, fallback = "Не удалось выполнить операцию. Повторите попытку.") {
  return Object.hasOwn(messages, code) ? messages[code] : fallback;
}

function show(element, text, tone) {
  if (element.textContent !== text) element.textContent = text;
  for (const style of ["success", "failure", "warning"]) element.classList.toggle(`text-${style}`, tone === style);
}

const operationTimeout = 70_000;
let reading;
async function request(path, body, token, timeout = 7000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const options = { cache: "no-store", mode: "same-origin", redirect: "error", signal: controller.signal };
    if (body !== undefined) {
      options.method = "POST";
      // WebKit uses this policy when computing the POST Origin. Keep it
      // available for the server check and restrict referrals to this origin.
      options.referrerPolicy = "same-origin";
      options.headers = { "Content-Type": "application/json", "X-CSRF-Token": token };
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    const data = await response.json();
    if (!response.ok) throw Object.assign(new Error(), { category: data.error_category, counts: data.counts });
    return data;
  } finally {
    clearTimeout(timer);
  }
}

function getSettings() {
  reading ??= request("/api/settings").finally(() => { reading = undefined; });
  return reading;
}

async function post(path, body, timeout) {
  const { csrf_token } = await getSettings();
  return request(path, body, csrf_token, timeout);
}

export function validHTTPS(value) {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname !== "" && !parsed.username &&
      !parsed.password && !value.includes("#") && /^https:\/\//.test(value) && !/\s/.test(value);
  } catch {
    return false;
  }
}

// Safari requires starting clipboard.write during the click. Pass the
// asynchronous fetch as the item data instead of awaiting it before write.
export async function copyFrom(source, clipboard, Item = globalThis.ClipboardItem) {
  const pending = Promise.resolve().then(source);
  if (typeof clipboard?.write === "function" && typeof Item === "function") {
    const blob = pending.then(uri => new Blob([uri], { type: "text/plain" }));
    void blob.catch(() => {});
    try {
      await clipboard.write([new Item({ "text/plain": blob })]);
      return null;
    } catch {
      return pending;
    }
  }
  const uri = await pending;
  if (typeof clipboard?.writeText === "function") {
    try {
      await clipboard.writeText(uri);
      return null;
    } catch { /* Leave the value in the temporary manual dialog. */ }
  }
  return uri;
}

let copying = false;
let copyOpener, copyTimer;
function copyNotice(text, tone) {
  const status = byID("copy-feedback");
  clearTimeout(copyTimer);
  show(status, text, tone);
  status.hidden = false;
  copyTimer = setTimeout(() => { status.hidden = true; }, 2500);
}

function selectCopyValue() {
  const field = byID("copy-value");
  field.focus();
  field.setSelectionRange(0, field.value.length);
}

export function nodeCopyButton(id) {
  const button = byID("copy-button-template").content.firstElementChild.cloneNode(true);
  button.addEventListener("click", async () => {
    const dialog = byID("copy-dialog");
    if (copying || dialog.open) return;
    copying = true;
    button.disabled = true;
    try {
      const manual = await copyFrom(async () => {
        const { uri } = await post("/api/nodes/copy", { id });
        if (typeof uri !== "string" || !/^vless:\/\//i.test(uri)) throw new Error();
        return uri;
      }, navigator.clipboard);
      if (manual === null) {
        copyNotice("Ссылка скопирована", "success");
      } else {
        copyOpener = button;
        byID("copy-value").value = manual;
        dialog.showModal();
        selectCopyValue();
      }
    } catch (error) {
      byID("copy-value").value = "";
      copyNotice(message(error.category, "Не удалось получить ссылку."), "failure");
    } finally {
      copying = false;
      button.disabled = false;
    }
  });
  return button;
}

export function initializeSettings(refreshSnapshot) {
  const dialog = byID("settings-dialog");
  const opener = byID("open-settings");
  const sourceForm = byID("source-form");
  const sourceInput = byID("new-source");
  const monitorForm = byID("monitor-form");
  const interval = byID("poll-interval");
  const parallelism = byID("poll-parallelism");
  const timeout = byID("poll-timeout");
  const control = byID("control-target");
  const vpn = byID("vpn-target");
  const importResult = byID("import-result");
  const monitorStatus = byID("monitor-status");
  const replaceSource = byID("replace-source");
  const refreshSubscription = byID("refresh-subscription");
  const importSource = byID("import-source");
  const save = byID("save-monitor");
  const counts = byID("import-counts");
  const countFields = [...counts.querySelectorAll("[data-count]")];
  let view, timer, editingRevision = "", seenApplied, dirty, saving = false, importing = false;
  let generation = 0;
  let importFeedback, saveFeedback;

  function setButtons() {
    const unavailable = !view || !!view.subscription_error || view.subscription.needs_migration;
    const busy = importing || view?.importing;
    replaceSource.disabled = importSource.disabled = unavailable || busy;
    refreshSubscription.disabled = unavailable || busy || !view?.subscription.has_source;
    save.disabled = !view || saving;
  }

  function hideSource() {
    sourceInput.value = "";
    sourceForm.hidden = true;
    replaceSource.setAttribute("aria-expanded", "false");
  }

  function renderSubscription() {
    const details = view?.subscription;
    byID("subscription-source").textContent = view?.subscription_error ? "Состояние подписки неизвестно" :
      details?.has_source ? "URL сохранён" : "URL не задан";
    const timestamp = Date.parse(details?.last_successful);
    byID("subscription-time").textContent = Number.isFinite(timestamp) ? dateFormat.format(timestamp) : "—";
    const latest = importFeedback ?? details?.last_operation;
    let text = latest ? (latest.error_category ? message(latest.error_category) : "Подписка обновлена") : "—";
    let tone = latest?.error_category ? "failure" : latest ? "success" : "";
    if (view?.subscription_error || details?.needs_migration) {
      text = message(view.subscription_error || "storage_migration_required");
      tone = "warning";
    }
    if (importing || view?.importing) {
      text = "Обновляем подписку…";
      tone = "";
    }
    show(importResult, text, tone);
    counts.hidden = !latest?.counts || importing || !!view?.importing;
    const report = latest?.counts;
    for (const field of countFields) {
      const key = field.dataset.count;
      const value = !field.hasAttribute("data-report-detail") || report?.report_version === 2 ? report?.[key] : undefined;
      field.textContent = numberText(value);
      if (key === "excluded" || key === "uncommitted") field.parentElement.hidden = !(value > 0);
    }
  }

  function fillMonitoring(current) {
    const data = current.saved ?? current.applied;
    editingRevision = current.saved?.revision ?? "";
    interval.value = data?.interval_minutes ?? "";
    parallelism.value = data?.parallelism ?? "";
    timeout.value = data?.timeout_seconds ?? "";
    control.value = vpn.value = "";
    control.placeholder = data?.control_origin ? "Без изменений" : "https://…";
    vpn.placeholder = data?.vpn_origin ? "Без изменений" : "https://…";
    byID("control-origin").textContent = data?.control_origin ?? "";
    byID("vpn-origin").textContent = data?.vpn_origin ?? "";
  }

  function renderMonitoring(fill) {
    const current = view.monitoring;
    if (fill || !dirty) fillMonitoring(current);
    const applied = current.applied;
    const label = {
      applied: "Настройки применены",
      pending: "Настройки сохранены. Ожидается применение.",
      unknown: current.saved ? "Настройки сохранены. Состояние планировщика неизвестно." : "Состояние планировщика неизвестно.",
      error: message(current.error_category, "Ошибка применения настроек."),
    };
    const active = byID("applied-summary");
    active.hidden = !applied || current.state === "applied";
    active.textContent = active.hidden ? "" :
      `Применено сейчас · ${numberText(applied.interval_minutes)} мин · ${applied.parallelism} паралл. · ${numberText(applied.timeout_seconds)} с · ${applied.control_origin} · ${applied.vpn_origin}`;
    const text = saving ? "Сохраняем настройки…" : saveFeedback ?? label[current.state] ?? label.unknown;
    const tone = saving ? "" : saveFeedback || current.state === "error" ? "failure" : current.state === "applied" ? "success" : "warning";
    show(monitorStatus, text, tone);
    if (applied) {
      if (seenApplied !== undefined && seenApplied !== applied.revision) refreshSnapshot();
      seenApplied = applied.revision;
    }
  }

  function render(fill = false) {
    if (!dialog.open || !view) return;
    renderSubscription();
    renderMonitoring(fill);
    setButtons();
  }

  async function update() {
    if (saving) return;
    const thisView = generation;
    try {
      const next = await getSettings();
      if (!dialog.open || thisView !== generation || saving) return;
      if (next.subscription.last_operation?.finished_at !== view?.subscription.last_operation?.finished_at) importFeedback = undefined;
      view = next;
      render();
    } catch {
      if (dialog.open && thisView === generation) show(monitorStatus, "Настройки временно недоступны.", "warning");
    }
  }

  async function importSubscription(url) {
    if (importing || view?.importing) return;
    if (url !== undefined && !validHTTPS(url)) {
      importFeedback = { error_category: "invalid_url" };
      renderSubscription();
      return;
    }
    const thisView = generation;
    importing = true;
    importFeedback = undefined;
    sourceInput.value = "";
    render();
    try {
      const counts = await post("/api/settings/subscription", url === undefined ? {} : { url }, operationTimeout);
      refreshSnapshot();
      if (thisView === generation) {
        importFeedback = { counts };
        hideSource();
      }
    } catch (error) {
      if (thisView === generation) importFeedback = { error_category: error.category || "import", counts: error.counts };
    } finally {
      importing = false;
      if (dialog.open) {
        render();
        void update();
      }
    }
  }

  async function saveMonitoring(event) {
    event.preventDefault();
    if (!view || saving) return;
    const thisView = generation;
    const body = {
      revision: editingRevision, interval_minutes: interval.valueAsNumber, parallelism: parallelism.valueAsNumber,
      timeout_seconds: timeout.valueAsNumber, control_url: control.value.trim(), vpn_url: vpn.value.trim(),
    };
    const basis = view.monitoring.saved ?? view.monitoring.applied;
    const validTarget = value => value ? validHTTPS(value) : !!basis;
    if (![interval, parallelism, timeout].every(input => input.validity.valid) ||
        !validTarget(body.control_url) || !validTarget(body.vpn_url)) {
      saveFeedback = message("config_invalid");
      renderMonitoring(false);
      return;
    }
    saving = true;
    saveFeedback = undefined;
    render();
    try {
      const current = await post("/api/settings/monitoring", body);
      if (thisView === generation && dialog.open) {
        view.monitoring = current;
        dirty = false;
        render(true);
      }
    } catch (error) {
      if (thisView === generation) saveFeedback = message(error.category);
    } finally {
      saving = false;
      render();
    }
  }

  opener.addEventListener("click", () => {
    if (dialog.open) return;
    generation++;
    view = undefined;
    dirty = false;
    importFeedback = saveFeedback = undefined;
    byID("subscription-source").textContent = "Загрузка…";
    byID("subscription-time").textContent = "—";
    byID("applied-summary").hidden = counts.hidden = true;
    show(importResult, "—");
    show(monitorStatus, "Загрузка настроек…");
    setButtons();
    dialog.showModal();
    void update();
    timer = setInterval(update, 2000);
  });
  byID("close-settings").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    generation++;
    clearInterval(timer);
    hideSource();
    monitorForm.reset();
    opener.focus();
  });
  replaceSource.setAttribute("aria-controls", "source-form");
  replaceSource.setAttribute("aria-expanded", "false");
  replaceSource.addEventListener("click", () => {
    sourceForm.hidden = false;
    replaceSource.setAttribute("aria-expanded", "true");
    sourceInput.focus();
  });
  byID("cancel-source").addEventListener("click", () => { hideSource(); replaceSource.focus(); });
  refreshSubscription.addEventListener("click", () => void importSubscription());
  sourceForm.addEventListener("submit", event => {
    event.preventDefault();
    void importSubscription(sourceInput.value.trim());
  });
  monitorForm.addEventListener("input", () => {
    dirty = true;
    saveFeedback = undefined;
    if (view) renderMonitoring(false);
  });
  monitorForm.addEventListener("submit", saveMonitoring);

  const copyDialog = byID("copy-dialog");
  byID("close-copy").addEventListener("click", () => copyDialog.close());
  byID("select-copy").addEventListener("click", selectCopyValue);
  copyDialog.addEventListener("close", () => {
    byID("copy-value").value = "";
    (copyOpener?.isConnected ? copyOpener : byID("search")).focus();
    copyOpener = undefined;
  });
  window.addEventListener("pagehide", () => {
    byID("copy-value").value = "";
    sourceInput.value = control.value = vpn.value = "";
  });
}
