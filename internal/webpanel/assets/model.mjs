export const refreshMS = 30_000;

export const states = Object.freeze({
  success: { label: "Доступен", tone: "success" },
  failure: { label: "Отказ", tone: "failure" },
  unsupported: { label: "Не поддерживается", short: "Несовместим", tone: "neutral" },
  infrastructure: { label: "Инфраструктурная ошибка", short: "Сбой проверки", tone: "warning" },
  cancelled: { label: "Проверка отменена", short: "Отменена", tone: "neutral" },
  skipped: { label: "Проверка пропущена", short: "Пропущена", tone: "neutral" },
  unknown: { label: "Нет проверок", tone: "neutral" },
});

const periods = new Set(["1h", "24h", "7d"]);
const numbers = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 });
const names = new Intl.Collator("ru-RU", { numeric: true, sensitivity: "base" });

// Only the presentation layer converts the Store's failure percentage.
export function availability(window) {
  if (!window || !Number.isFinite(window.valid) || window.valid <= 0 ||
      !Number.isFinite(window.failure_percent) || window.failure_percent < 0 || window.failure_percent > 100) {
    return null;
  }
  return 100 - window.failure_percent;
}

export function numberText(value) {
  return Number.isFinite(value) ? numbers.format(value) : "—";
}

export function availabilityText(value) {
  if (!Number.isFinite(value)) return "—";
  const displayed = numberText(value);
  if (value < 100 && displayed === "100") return "<100%";
  return `${displayed}%`;
}

export function availabilityTone(value) {
  if (!Number.isFinite(value)) return "muted";
  if (value === 100) return "success";
  return value >= 90 ? "warning" : "failure";
}

export function defaultDirection(field) {
  return periods.has(field) ? "descending" : "ascending";
}

export function visibleNodes(nodes, filters, sort) {
  const query = filters.query.trim().toLocaleLowerCase("ru-RU");
  return nodes.filter(node =>
    (!query || node.name.toLocaleLowerCase("ru-RU").includes(query)) &&
    (!filters.transport || node.transport === filters.transport) &&
    (!filters.security || node.security === filters.security) &&
    (!filters.state || node.state === filters.state)
  ).sort((a, b) => compare(a, b, sort));
}

function compare(a, b, sort) {
  const direction = sort.direction === "descending" ? -1 : 1;
  const byName = names.compare(a.name, b.name) || names.compare(a.id, b.id);
  if (sort.field === "name") return direction * byName;
  const left = sortValue(a, sort.field);
  const right = sortValue(b, sort.field);
  // Missing measurements stay at the end, independently of the sort direction.
  if (left === null) return right === null ? byName : 1;
  if (right === null) return -1;
  return direction * (left - right) || byName;
}

function sortValue(node, field) {
  if (periods.has(field)) return availability(node.windows[field]);
  return Number.isFinite(node[field]) ? node[field] : null;
}

export function serializeRefresh(load, accept, fail) {
  let pending;
  return () => {
    pending ??= Promise.resolve().then(load).then(accept).catch(fail).finally(() => { pending = undefined; });
    return pending;
  };
}
