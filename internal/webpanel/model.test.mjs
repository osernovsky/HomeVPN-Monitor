import assert from "node:assert/strict";
import test from "node:test";
import {
  availability, availabilityText, availabilityTone, defaultDirection,
  refreshMS, serializeRefresh, states, visibleNodes,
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
    { id: "b", name: "Узел 10", last_latency_ms: 100, windows: { "1h": { failure_percent: 0.02, valid: 9000 } } },
    { id: "c", name: "Узел 2", last_latency_ms: 50, windows: { "1h": { failure_percent: 0.01, valid: 10000 } } },
    { id: "a", name: "Узел 1", last_latency_ms: null, windows: { "1h": { failure_percent: null, valid: 0 } } },
  ];
  const order = (field, direction = defaultDirection(field)) => visibleNodes(nodes, { query: "" }, { field, direction }).map(n => n.id);
  assert.deepEqual(order("last_latency_ms"), ["c", "b", "a"]);
  assert.deepEqual(order("last_latency_ms", "descending"), ["b", "c", "a"]);
  assert.deepEqual(order("1h"), ["c", "b", "a"]);
  assert.deepEqual(order("1h", "ascending"), ["b", "c", "a"]);
  assert.deepEqual(order("name"), ["a", "c", "b"]);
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
