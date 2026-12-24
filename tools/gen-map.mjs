// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx
// 地図の輪郭（web/world.ts）を作る。結果をコミットしてあるので、普段は動かさなくてよい。
// 使い方: npm i world-atlas topojson-client d3-geo i18n-iso-countries のあと、node gen-map.mjs > web/world.ts
// 元データ: Natural Earth（パブリックドメイン。world-atlas 経由）
import fs from "fs";
import { geoNaturalEarth1, geoPath, geoCentroid, geoArea } from "d3-geo";
import { feature } from "topojson-client";
const M = process.env.MODULES ?? "node_modules";
const read = f => JSON.parse(fs.readFileSync(`${M}/${f}`));
const alpha2 = Object.fromEntries(read("i18n-iso-countries/codes.json").map(c => [c[2], c[0]]));
const load = f => { const t = read(`world-atlas/${f}`); return feature(t, t.objects.countries).features; };
const W = 1000, rough = load("countries-110m.json").filter(f => f.id !== "010"), fine = load("countries-50m.json"); // 南極は省く
const pr = geoNaturalEarth1().rotate([-150, 0]).fitWidth(W, { type: "FeatureCollection", features: rough });
const path = geoPath(pr).digits(1), box = path.bounds({ type: "FeatureCollection", features: rough });
pr.translate([pr.translate()[0] - box[0][0], pr.translate()[1] - box[0][1]]);
const shapes = rough.map(f => [alpha2[f.id] ?? "", path(f)]);
const spots = {}, size = {};
for (const f of fine) {
  const id = alpha2[f.id];
  if (!id || geoArea(f) < (size[id] ?? 0)) continue; // 同じ国コードの離島より、広い方を使う
  size[id] = geoArea(f);
  // 海外領土に引きずられないよう、一番大きい島の中心を使う
  let g = f.geometry;
  if (g.type === "MultiPolygon") g = { type: "Polygon", coordinates: g.coordinates.reduce((a, b) => geoArea({ type: "Polygon", coordinates: a }) > geoArea({ type: "Polygon", coordinates: b }) ? a : b) };
  spots[id] = pr(geoCentroid(g)).map(v => +v.toFixed(1));
}
console.log(`// tools/gen-map.mjs で作ったもの。手で直さない。元データ: Natural Earth（パブリックドメイン）
export const WORLD = { w: ${W}, h: ${Math.ceil(box[1][1] - box[0][1])} };
export const SHAPES: [string, string][] = ${JSON.stringify(shapes)};
export const SPOTS: Record<string, [number, number]> = ${JSON.stringify(spots)};`);
