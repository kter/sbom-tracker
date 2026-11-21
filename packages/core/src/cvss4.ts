/*
 * Ported from FIRST’s cvss-v4-calculator at commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a.
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

import { macroVectorScores, maxComposed, maxSeverity } from "./cvss4-data.js";

// Valid metric values from FIRST’s cvss_config.js.
const baseMetricValues = {
  AV: ["N", "A", "L", "P"],
  AC: ["L", "H"],
  AT: ["N", "P"],
  PR: ["N", "L", "H"],
  UI: ["N", "P", "A"],
  VC: ["H", "L", "N"],
  VI: ["H", "L", "N"],
  VA: ["H", "L", "N"],
  SC: ["H", "L", "N"],
  SI: ["H", "L", "N"],
  SA: ["H", "L", "N"],
};

const metricValues: Readonly<Record<string, readonly string[]>> = {
  ...baseMetricValues,
  // Supplemental Metrics
  S: ["X", "N", "P"],
  AU: ["X", "N", "Y"],
  R: ["X", "A", "U", "I"],
  V: ["X", "D", "C"],
  RE: ["X", "L", "M", "H"],
  U: ["X", "Clear", "Green", "Amber", "Red"],
  // Environmental (Modified Base Metrics)
  MAV: ["X", "N", "A", "L", "P"],
  MAC: ["X", "L", "H"],
  MAT: ["X", "N", "P"],
  MPR: ["X", "N", "L", "H"],
  MUI: ["X", "N", "P", "A"],
  MVC: ["X", "H", "L", "N"],
  MVI: ["X", "H", "L", "N"],
  MVA: ["X", "H", "L", "N"],
  MSC: ["X", "H", "L", "N"],
  MSI: ["X", "S", "H", "L", "N"],
  MSA: ["X", "S", "H", "L", "N"],
  // Environmental (Security Requirements)
  CR: ["X", "H", "M", "L"],
  IR: ["X", "H", "M", "L"],
  AR: ["X", "H", "M", "L"],
  // Threat Metrics
  E: ["X", "A", "P", "U"],
};

const baseMetrics = Object.keys(baseMetricValues);
const impactMetrics = ["VC", "VI", "VA", "SC", "SI", "SA"];

// FIRST's severity distances use decimal steps. Keep the individual
// subtractions and the order of the sums for reference-compatible rounding.
const severityLevels: Readonly<Record<string, Readonly<Record<string, number>>>> = {
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0.0, L: 0.1, H: 0.2 },
  UI: { N: 0.0, P: 0.1, A: 0.2 },
  AC: { L: 0.0, H: 0.1 },
  AT: { N: 0.0, P: 0.1 },
  VC: { H: 0.0, L: 0.1, N: 0.2 },
  VI: { H: 0.0, L: 0.1, N: 0.2 },
  VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 },
  IR: { H: 0.0, M: 0.1, L: 0.2 },
  AR: { H: 0.0, M: 0.1, L: 0.2 },
};

function parseVector(vector: string): Map<string, string> | null {
  const [version, ...segments] = vector.split("/");
  if (version !== "CVSS:4.0") return null;

  const metrics = new Map<string, string>();
  for (const segment of segments) {
    const [name, value, extra] = segment.split(":");
    if (!name || !value || extra !== undefined || metrics.has(name) ||
        !Object.hasOwn(metricValues, name) || !metricValues[name]!.includes(value)) return null;
    metrics.set(name, value);
  }
  return baseMetrics.every((name) => metrics.has(name)) ? metrics : null;
}

function lookup(eq1: number, eq2: number, eq3: number, eq4: number, eq5: number, eq6: number): number {
  return macroVectorScores[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`] ?? NaN;
}

export function cvss4BaseScore(vector: string): number | null {
  const metrics = parseVector(vector);
  if (!metrics) return null;
  if (impactMetrics.every((name) => metrics.get(name) === "N")) return 0;

  // MacroVector EQ1–EQ6 with all non-base metrics set to X. FIRST's
  // defaults make E=A and CR=IR=AR=H, and leave modified impacts unset.
  const av = metrics.get("AV");
  const pr = metrics.get("PR");
  const ui = metrics.get("UI");
  const eq1 = av === "N" && pr === "N" && ui === "N" ? 0
    : av !== "P" && (av === "N" || pr === "N" || ui === "N") ? 1 : 2;
  const eq2 = metrics.get("AC") === "L" && metrics.get("AT") === "N" ? 0 : 1;
  const vc = metrics.get("VC");
  const vi = metrics.get("VI");
  const va = metrics.get("VA");
  const eq3 = vc === "H" && vi === "H" ? 0 : vc === "H" || vi === "H" || va === "H" ? 1 : 2;
  const eq4 = ["SC", "SI", "SA"].some((name) => metrics.get(name) === "H") ? 1 : 2;
  const eq5 = 0;
  const eq6 = eq3 === 2 ? 1 : 0;

  // Find the next lower MacroVector in each dimension. When EQ3/EQ6 are
  // both zero, the reference takes the higher score of the two paths.
  const value = lookup(eq1, eq2, eq3, eq4, eq5, eq6);
  const lowerEq3Score = lookup(eq1, eq2, eq3 + 1, eq4, eq5, eq6);
  const lowerEq6Score = lookup(eq1, eq2, eq3, eq4, eq5, eq6 + 1);
  let lowerEq3Eq6Score = lookup(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1);
  if (eq3 === 0) lowerEq3Eq6Score = lowerEq6Score > lowerEq3Score ? lowerEq6Score : lowerEq3Score;
  if (eq3 === 1) lowerEq3Eq6Score = lowerEq6Score;

  // Compose the highest vectors in the same order as FIRST and use the
  // first one that is at least as severe for every metric.
  const fragments = [
    maxComposed.eq1[eq1], maxComposed.eq2[eq2],
    eq3 === 2 ? maxComposed.eq3[2][1] : maxComposed.eq3[eq3][0],
    maxComposed.eq4[eq4], maxComposed.eq5[eq5],
  ];
  const maxVectors = fragments.reduce<string[]>((vectors, group) =>
    vectors.flatMap((prefix) => group.map((part) => prefix + part)), [""]);
  const selected = new Map(baseMetrics.map((name) => [name, metrics.get(name)!]));
  selected.set("CR", "H").set("IR", "H").set("AR", "H");

  let distances = new Map<string, number>();
  for (const maxVector of maxVectors) {
    distances = new Map(maxVector.split("/").filter(Boolean).slice(0, -1).map((segment) => {
      const [name, maxValue] = segment.split(":") as [string, string];
      const levels = severityLevels[name]!;
      return [name, levels[selected.get(name)!]! - levels[maxValue]!];
    }));
    if ([...distances.values()].every((distance) => distance >= 0)) break;
  }

  const step = 0.1;
  const eq3Eq6Depth = eq3 === 2 ? maxSeverity.eq3eq6[2][1] : maxSeverity.eq3eq6[eq3][0];
  const comparisons = [
    {
      lowerScore: lookup(eq1 + 1, eq2, eq3, eq4, eq5, eq6),
      distance: distances.get("AV")! + distances.get("PR")! + distances.get("UI")!,
      depth: maxSeverity.eq1[eq1] * step,
    },
    {
      lowerScore: lookup(eq1, eq2 + 1, eq3, eq4, eq5, eq6),
      distance: distances.get("AC")! + distances.get("AT")!,
      depth: maxSeverity.eq2[eq2] * step,
    },
    {
      lowerScore: lowerEq3Eq6Score,
      distance: distances.get("VC")! + distances.get("VI")! + distances.get("VA")! +
        distances.get("CR")! + distances.get("IR")! + distances.get("AR")!,
      depth: eq3Eq6Depth * step,
    },
    {
      lowerScore: lookup(eq1, eq2, eq3, eq4 + 1, eq5, eq6),
      distance: distances.get("SC")! + distances.get("SI")! + distances.get("SA")!,
      depth: maxSeverity.eq4[eq4] * step,
    },
    {
      // EQ5 contributes zero distance and still counts toward the mean.
      lowerScore: lookup(eq1, eq2, eq3, eq4, eq5 + 1, eq6),
      distance: 0,
      depth: maxSeverity.eq5[eq5] * step,
    },
  ];

  let existingLower = 0;
  let normalizedDistance = 0;
  for (const { lowerScore, distance, depth } of comparisons) {
    const availableDistance = value - lowerScore;
    if (Number.isNaN(availableDistance)) continue;
    existingLower++;
    normalizedDistance += availableDistance * (distance / depth);
  }

  const meanDistance = existingLower === 0 ? 0 : normalizedDistance / existingLower;
  const score = Math.min(10, Math.max(0, value - meanDistance));
  return Math.round(score * 10) / 10;
}
