import assert from "node:assert/strict";
import test from "node:test";
import {
  availability, availabilityText, availabilityTone, defaultDirection,
  refreshMS, reliability, scoreText, serializeRefresh, snapshotRatings, states, visibleNodes,
} from "./assets/model.mjs";

test("availability conversion has a denominator and honest endpoints", () => {
  for (const [failure, expected] of [[0, 100], [25, 75], [100, 0], [null, null]]) {
    assert.equal(availability({ failure_percent: failure, valid: 4 }), expected);
  }
  assert.equal(availability({ failure_percent: 0, valid: 0 }), null);
  assert.equal(availabilityText(null), "—");
  assert.equal(availabilityText(0), "0%");
  assert.equal(availabilityText(99.55), "99,6%");
  assert.equal(availabilityText(99.99), "<100%");
  assert.equal(availabilityText(100), "100%");
  assert.equal(availabilityText(94.99), "95%");
  assert.deepEqual([100, 99.99, 90, 89.99, null].map(availabilityTone), ["success", "warning", "warning", "failure", "muted"]);
});

test("numerical sort uses unrounded values, placing null last both ways", () => {
  const nodes = [
    { id: "b", name: "Узел 10", average_latency_ms: 1, average_latency_1h_ms: 100, windows: { "1h": { failure_percent: 0.02, valid: 9000 } } },
    { id: "c", name: "Узел 2", average_latency_1h_ms: 50, windows: { "1h": { failure_percent: 0.01, valid: 10000 } } },
    { id: "a", name: "Узел 1", average_latency_ms: 50, average_latency_1h_ms: null, windows: { "1h": { failure_percent: null, valid: 0 } } },
  ];
  const order = (field, direction = defaultDirection(field)) => visibleNodes(nodes, { query: "" }, { field, direction }).map(n => n.id);
  assert.deepEqual(order("average_latency_1h_ms"), ["c", "b", "a"]);
  assert.deepEqual(order("average_latency_1h_ms", "descending"), ["b", "c", "a"]);
  assert.deepEqual(order("1h"), ["c", "b", "a"]);
  assert.deepEqual(order("1h", "ascending"), ["b", "c", "a"]);
  assert.deepEqual(order("name"), ["a", "c", "b"]);
});

function scoredNode(id, failures, { week = 24, state = "success", stale = false, name = id } = {}) {
  const [hourFailures, dayFailures, weekFailures] = Array.isArray(failures) ? failures : [failures, failures, failures];
  return {
    id, name, state, stale,
    windows: {
      "1h": { failure_percent: hourFailures, valid: 4 },
      "24h": { failure_percent: dayFailures, valid: 12 },
      "7d": { failure_percent: weekFailures, valid: week },
    },
  };
}

test("reliability uses the fixed 50/30/20 weights and only valid windows", () => {
  const full = scoredNode("full", [50, 20, 5]);
  assert.deepEqual(reliability(full), { score: 68, preliminary: false });
  assert.deepEqual(reliability(scoredNode("partial", [null, 20, 5])), { score: 86, preliminary: true });
  assert.deepEqual(reliability(scoredNode("empty-week", [50, 20, 0], { week: 0 })), { score: 61.25, preliminary: true });
  assert.deepEqual(reliability(scoredNode("only-week", [null, null, 5])), { score: 95, preliminary: true });
  assert.deepEqual(reliability(scoredNode("small-week", [50, 20, 5], { week: 23 })), { score: 68, preliminary: true });
  assert.deepEqual(reliability(scoredNode("no-success", 100, { state: "failure" })), { score: 0, preliminary: false });
  for (const node of [scoredNode("unsupported", 0, { state: "unsupported" }), scoredNode("no-valid", null), { state: "unknown" }]) {
    assert.deepEqual(reliability(node), { score: null, preliminary: false });
  }
});

test("reliability order prioritizes fresh success and complete scores in both directions", () => {
  const nodes = [
    scoredNode("unsupported", 0, { state: "unsupported" }),
    scoredNode("fresh-low", 35),
    scoredNode("fresh-preliminary", 0, { week: 23 }),
    scoredNode("stale-high", 0, { stale: true }),
    scoredNode("last-failure", 12, { state: "failure" }),
    scoredNode("fresh-high", 10),
    scoredNode("other-preliminary", 5, { state: "cancelled", week: 22 }),
    scoredNode("unknown", null, { state: "unknown" }),
  ];
  const ratings = snapshotRatings(nodes);
  const order = direction => visibleNodes(nodes, { query: "" }, { field: "reliability", direction }, ratings).map(node => node.id);
  assert.equal(defaultDirection("reliability"), "descending");
  assert.deepEqual(order(defaultDirection("reliability")), [
    "fresh-high", "fresh-low", "fresh-preliminary", "stale-high", "last-failure", "other-preliminary", "unknown", "unsupported",
  ]);
  assert.deepEqual(order("ascending"), [
    "fresh-low", "fresh-high", "fresh-preliminary", "last-failure", "stale-high", "other-preliminary", "unknown", "unsupported",
  ]);
});

test("reliability sorts at full precision with name and ID as ties regardless of latency", () => {
  const nodes = [
    { ...scoredNode("z", 0.01, { name: "Альфа" }), average_latency_1h_ms: 1, last_latency_ms: 2 },
    { ...scoredNode("b", 0.02, { name: "Аарон" }), average_latency_1h_ms: 8000, last_latency_ms: null },
    { ...scoredNode("c", 0.01, { name: "Бета" }), average_latency_1h_ms: null, last_latency_ms: 1 },
    { ...scoredNode("a", 0.01, { name: "Альфа" }), average_latency_1h_ms: 9000, last_latency_ms: 9000 },
  ];
  const ratings = snapshotRatings(nodes);
  const order = direction => visibleNodes(nodes, { query: "" }, { field: "reliability", direction }, ratings).map(node => node.id);
  assert.ok(reliability(nodes[0]).score > reliability(nodes[1]).score);
  assert.deepEqual(nodes.map(node => scoreText(reliability(node).score)), ["<100", "<100", "<100", "<100"]);
  assert.deepEqual([null, 0, 91.67, 100].map(scoreText), ["—", "0", "91,7", "100"]);
  assert.equal(reliability(nodes[0]).score, reliability(nodes[3]).score);
  assert.deepEqual(order("descending"), ["a", "z", "c", "b"]);
  assert.deepEqual(order("ascending"), ["b", "a", "z", "c"]);
});

function hourly(id, failure, latency, options = {}) {
  const { count = 6, ...metadata } = options;
  return { ...scoredNode(id, failure, metadata), average_latency_1h_ms: latency, successful_1h: count };
}

test("reference limits and all approved mathematical examples", () => {
  const examples = [
    [100, 300, 0, 100], [100, 450, 1.25, 98.75], [100, 600, 2.5, 97.5],
    [100, 750, 3.75, 96.25], [100, 900, 5, 95], [99.9, 200, 5, 94.9],
    [98, 350, 5, 93], [92, 280, 5, 87], [50, 400, 5, 45], [3, 500, 5, 0],
  ];
  const nodes = examples.map(([base, latency], index) => hourly(String(index), 100 - base, latency));
  const ratings = snapshotRatings(nodes);
  for (const [index, [base, , penalty, score]] of examples.entries()) {
    const actual = ratings.get(nodes[index]);
    assert.deepEqual([actual.base, actual.penalty, actual.score], [base, penalty, score]);
    assert.deepEqual(actual.reference, base === 100 ? { min: 300, max: 900 } : null);
  }
  const exact = hourly("exact", 0, 0, { count: 1 });
  const imperfect = hourly("imperfect", 0.01, 0);
  const tinyFailure = hourly("tiny", [0, 0, 1e-14], 0);
  const boundary = snapshotRatings([exact, imperfect, tinyFailure]);
  assert.equal(boundary.get(exact).score, 100);
  assert.equal(boundary.get(imperfect).base, 99.99);
  assert.equal(boundary.get(imperfect).score, 94.99);
  assert.ok(boundary.get(tinyFailure).score < 95 && boundary.get(tinyFailure).base < 100);
  assert.deepEqual([94.94, 94.99, 95, 99.95, 100].map(scoreText), ["94,9", "<95", "95", "<100", "100"]);
});

test("ineligible perfect nodes score 95 and do not set the range", () => {
  const eligible = hourly("eligible", 0, 400, { count: 1 });
  const others = [
    hourly("stale", 0, 2000, { stale: true }),
    hourly("short-history", 0, 1, { week: 23 }),
    hourly("empty-window", [null, 0, 0], null, { count: 0 }),
    hourly("last-cancelled", 0, 999, { state: "cancelled" }),
    hourly("missing-latency", 0, null),
    hourly("zero-count", 0, 1, { count: 0 }),
    hourly("invalid-latency", 0, Infinity),
    hourly("negative-latency", 0, -1),
  ];
  const noRating = [hourly("unknown", null, 150), hourly("unsupported", 0, 150, { state: "unsupported" })];
  const imperfect = hourly("ordinary", 3, 9);
  const ratings = snapshotRatings([eligible, imperfect, ...others, ...noRating]);
  assert.equal(ratings.get(eligible).score, 100);
  assert.deepEqual(ratings.get(eligible).reference, { min: 400, max: 400 });
  for (const node of others) {
    const result = ratings.get(node);
    assert.deepEqual([result.score, result.penalty, result.reference], [95, 5, null]);
    assert.ok(result.reason);
  }
  for (const node of noRating) assert.equal(ratings.get(node).score, null);
  const withoutReference = snapshotRatings([imperfect, ...others]);
  assert.equal(withoutReference.get(imperfect).score, 92);
  for (const node of others) assert.equal(withoutReference.get(node).score, 95);
});

test("equal and nearly equal delays are finite and scale is stable through filters", () => {
  const low = { ...hourly("low", 0, 600), transport: "raw" };
  const same = { ...hourly("same", 0, 600), transport: "raw" };
  const high = { ...hourly("high", 0, 600 + 2 ** -43), transport: "grpc" };
  const sort = { field: "reliability", direction: "ascending" };
  const equal = snapshotRatings([low, same]);
  assert.deepEqual([equal.get(low).score, equal.get(same).score], [100, 100]);
  const all = [low, same, high];
  const scores = snapshotRatings(all);
  assert.deepEqual([scores.get(low).score, scores.get(high).score], [100, 95]);
  const filtered = visibleNodes(all, { query: "high", transport: "grpc", state: "success" }, sort, scores);
  assert.deepEqual(filtered.map(node => scores.get(node).score), [95]);
  assert.equal(snapshotRatings(filtered).get(high).score, 100);
  const updated = { ...high, windows: { ...high.windows, "1h": { valid: 4, failure_percent: 25 } } };
  const replacement = snapshotRatings([low, same, updated]);
  assert.equal(replacement.get(updated).score, 82.5);
  assert.equal(replacement.get(low).score, 100);
});

test("filters match names, transport, security and the last outcome", () => {
  const base = { query: "гЕРМ", transport: "raw", security: "tls", state: "failure" };
  const nodes = [
    { id: "1", name: "Германия 01", transport: "raw", security: "tls", state: "failure", stale: true, windows: { "7d": { failure_percent: 1, valid: 300 } } },
    { id: "2", name: "Германия 02", transport: "raw", security: "reality", state: "success" },
    { id: "3", name: "Финляндия", transport: "ws", security: "none", state: "unsupported" },
  ];
  const results = visibleNodes(nodes, base, { field: "name", direction: "ascending" });
  assert.deepEqual(results.map(n => n.id), ["1"]);
  assert.equal(states[results[0].state].tone, "failure");
  assert.equal(availability(results[0].windows["7d"]), 99);
  assert.equal(Object.keys(states).length, 7);
  assert.equal(new Set(Object.values(states).map(state => state.label)).size, 7);
});

test("refresh is single-flight and a failed refresh preserves the last snapshot", async () => {
  assert.equal(refreshMS, 30_000);
  let callbacks, last, loads = 0, failures = 0;
  const refresh = serializeRefresh(() => {
    loads++;
    return new Promise((resolve, reject) => { callbacks = { resolve, reject }; });
  }, snapshot => { last = snapshot; }, () => { failures++; });
  const first = refresh();
  assert.equal(refresh(), first);
  await Promise.resolve();
  assert.equal(loads, 1);
  callbacks.resolve({ active: 9 });
  await first;
  const second = refresh();
  await Promise.resolve();
  callbacks.reject(new Error("storage_busy"));
  await second;
  assert.equal(failures, 1);
  assert.deepEqual(last, { active: 9 });
  const third = refresh();
  await Promise.resolve();
  callbacks.resolve({ active: 10 });
  await third;
  assert.deepEqual(last, { active: 10 });
  assert.equal(loads, 3);
});
