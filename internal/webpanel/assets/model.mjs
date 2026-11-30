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

const windowWeights = new Map([["1h", 50], ["24h", 30], ["7d", 20]]);
export const weeklyMinimumChecks = 24;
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

export function reliability(node) {
  if (node.state === "unsupported") return { score: null, preliminary: false };

  let weightedAvailability = 0;
  let totalWeight = 0;
  for (const [period, weight] of windowWeights) {
    const value = availability(node.windows?.[period]);
    if (value === null) continue;
    weightedAvailability += weight * value;
    totalWeight += weight;
  }
  if (totalWeight === 0) return { score: null, preliminary: false };

  // Renormalize the weights over the windows with actual observations.
  return {
    score: weightedAvailability / totalWeight,
    preliminary: totalWeight < 100 || node.windows["7d"].valid < weeklyMinimumChecks,
  };
}

export function numberText(value) {
  return Number.isFinite(value) ? numbers.format(value) : "—";
}

export function scoreText(value) {
  const displayed = numberText(value);
  return displayed === "100" && value < 100 ? "<100" : displayed;
}

export function availabilityText(value) {
  return Number.isFinite(value) ? `${scoreText(value)}%` : "—";
}

export function availabilityTone(value) {
  if (!Number.isFinite(value)) return "muted";
  if (value === 100) return "success";
  return value >= 90 ? "warning" : "failure";
}

export function defaultDirection(field) {
  return field === "reliability" || windowWeights.has(field) ? "descending" : "ascending";
}

export function visibleNodes(nodes, filters, sort) {
  const query = filters.query.trim().toLocaleLowerCase("ru-RU");
  const matches = nodes.filter(node =>
    (!query || node.name.toLocaleLowerCase("ru-RU").includes(query)) &&
    (!filters.transport || node.transport === filters.transport) &&
    (!filters.security || node.security === filters.security) &&
    (!filters.state || node.state === filters.state)
  );
  const scores = sort.field === "reliability" ? new Map(matches.map(node => [node, reliability(node)])) : null;
  return matches.sort((a, b) => compare(a, b, sort, scores));
}

function compare(a, b, sort, scores) {
  const direction = sort.direction === "descending" ? -1 : 1;
  const byName = names.compare(a.name, b.name) || names.compare(a.id, b.id);
  if (sort.field === "name") return direction * byName;
  if (scores) return compareReliability(a, b, scores.get(a), scores.get(b), direction) || byName;
  const left = sortValue(a, sort.field);
  const right = sortValue(b, sort.field);
  // Missing measurements stay at the end, independently of the sort direction.
  if (left === null) return right === null ? byName : 1;
  if (right === null) return -1;
  return direction * (left - right) || byName;
}

function compareReliability(a, b, left, right, direction) {
  if (left.score === null) return right.score === null ? 0 : 1;
  if (right.score === null) return -1;

  // Reversing the score order leaves the state and confidence groups in place.
  const leftFresh = a.state === "success" && !a.stale;
  const rightFresh = b.state === "success" && !b.stale;
  return Number(rightFresh) - Number(leftFresh) ||
    Number(left.preliminary) - Number(right.preliminary) || direction * (left.score - right.score);
}

function sortValue(node, field) {
  if (windowWeights.has(field)) return availability(node.windows?.[field]);
  return Number.isFinite(node[field]) ? node[field] : null;
}

export function serializeRefresh(load, accept, fail) {
  let pending;
  return () => {
    pending ??= Promise.resolve().then(load).then(accept).catch(fail).finally(() => { pending = undefined; });
    return pending;
  };
}
