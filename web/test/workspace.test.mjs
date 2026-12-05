import assert from 'node:assert/strict';
import test from 'node:test';
import { fitBounds } from '../src/workspace.js';

// The server rejects bounds that leave the window, by even one ulp.
const inside = ([x, y, w, h]) => x >= 0 && y >= 0 && w > 0 && h > 0 && x + w <= 1 && y + h <= 1;

test('dragged and resized layer bounds stay inside the window', () => {
  assert.deepEqual(fitBounds([0.25, 0.5, 0.5, 0.25]), [0.25, 0.5, 0.5, 0.25]);
  assert.deepEqual(fitBounds([-0.2, 1.4, 0.3, 0.3]), [0, 0.7, 0.3, 0.3]);
  assert.deepEqual(fitBounds([0.5, 0.5, 2, 0.01]), [0, 0.5, 1, 0.05]);
  const steps = [-0.2, 0, 0.1, 0.15, 0.3, 1 / 3, 0.7, 0.85, 0.9000000000000001, 1, 1.2];
  for (const x of steps) for (const w of steps) {
    const r = fitBounds([x, 1 - x, w, 1 - w]);
    assert.ok(inside(r), `${r} leaves the window`);
  }
  assert.ok(inside(fitBounds([0.1, 0.1, 0.9000000000000001, 0.9000000000000001])));
});
