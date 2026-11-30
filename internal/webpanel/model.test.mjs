import assert from "node:assert/strict";
import test from "node:test";
import {
  availability, availabilityText, availabilityTone, defaultDirection,
  refreshMS, reliability, scoreText, serializeRefresh, states, visibleNodes,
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
  assert.deepEqual([100, 99.99, 90, 89.99, null].map(availabilityTone), ["success", "warning", "warning", "failure", "muted"]);
});

test("numerical sort uses unrounded values, placing null last both ways", () => {
  const nodes = [
    { id: "b", name: "Узел 10", average_latency_ms: 100, windows: { "1h": { failure_percent: 0.02, valid: 9000 } } },
    { id: "c", name: "Узел 2", average_latency_ms: 50, windows: { "1h": { failure_percent: 0.01, valid: 10000 } } },
    { id: "a", name: "Узел 1", average_latency_ms: null, windows: { "1h": { failure_percent: null, valid: 0 } } },
  ];
  const order = (field, direction = defaultDirection(field)) => visibleNodes(nodes, { query: "" }, { field, direction }).map(n => n.id);
  assert.deepEqual(order("average_latency_ms"), ["c", "b", "a"]);
  assert.deepEqual(order("average_latency_ms", "descending"), ["b", "c", "a"]);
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
  const order = direction => visibleNodes(nodes, { query: "" }, { field: "reliability", direction }).map(node => node.id);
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
    { ...scoredNode("z", 0.01, { name: "Альфа" }), average_latency_ms: 1, last_latency_ms: 2 },
    { ...scoredNode("b", 0.02, { name: "Аарон" }), average_latency_ms: 8000, last_latency_ms: null },
    { ...scoredNode("c", 0.01, { name: "Бета" }), average_latency_ms: null, last_latency_ms: 1 },
    { ...scoredNode("a", 0.01, { name: "Альфа" }), average_latency_ms: 9000, last_latency_ms: 9000 },
  ];
  const order = direction => visibleNodes(nodes, { query: "" }, { field: "reliability", direction }).map(node => node.id);
  assert.ok(reliability(nodes[0]).score > reliability(nodes[1]).score);
  assert.deepEqual(nodes.map(node => scoreText(reliability(node).score)), ["<100", "<100", "<100", "<100"]);
  assert.deepEqual([null, 0, 91.67, 100].map(scoreText), ["—", "0", "91,7", "100"]);
  assert.equal(reliability(nodes[0]).score, reliability(nodes[3]).score);
  assert.deepEqual(order("descending"), ["a", "z", "c", "b"]);
  assert.deepEqual(order("ascending"), ["b", "a", "z", "c"]);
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
