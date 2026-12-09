// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
//
// 评分计算过程追踪 / Scoring trace
// 与 cvss_score.js 使用完全相同的算法（同一套查表数据与阈值），
// 额外返回各等价集（EQ）的中间量，用于在界面上展示计算过程。
// 注意：最终分与 cvss_score() 的结果一致，本文件不改变任何评分结果。

function cvssScoreTrace(cvssSelected, lookup, maxSeverityData, macroVectorResult) {
    const AV_levels = { "N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3 };
    const PR_levels = { "N": 0.0, "L": 0.1, "H": 0.2 };
    const UI_levels = { "N": 0.0, "P": 0.1, "A": 0.2 };
    const AC_levels = { "L": 0.0, "H": 0.1 };
    const AT_levels = { "N": 0.0, "P": 0.1 };
    const VC_levels = { "H": 0.0, "L": 0.1, "N": 0.2 };
    const VI_levels = { "H": 0.0, "L": 0.1, "N": 0.2 };
    const VA_levels = { "H": 0.0, "L": 0.1, "N": 0.2 };
    const SC_levels = { "H": 0.1, "L": 0.2, "N": 0.3 };
    const SI_levels = { "S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3 };
    const SA_levels = { "S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3 };
    const CR_levels = { "H": 0.0, "M": 0.1, "L": 0.2 };
    const IR_levels = { "H": 0.0, "M": 0.1, "L": 0.2 };
    const AR_levels = { "H": 0.0, "M": 0.1, "L": 0.2 };

    // 无影响短路：六个影响类指标全为 N 时直接归零
    if (["VC", "VI", "VA", "SC", "SI", "SA"].every((metric) => m(cvssSelected, metric) == "N")) {
        return {
            score: 0,
            base: 0,
            mean: 0,
            rows: [],
            shortCircuit: true,
            macroVector: macroVectorResult
        };
    }

    const base = lookup[macroVectorResult];
    if (base === undefined) {
        return { score: 0, base: 0, mean: 0, rows: [], shortCircuit: true, macroVector: macroVectorResult };
    }

    const eq1 = parseInt(macroVectorResult[0]);
    const eq2 = parseInt(macroVectorResult[1]);
    const eq3 = parseInt(macroVectorResult[2]);
    const eq4 = parseInt(macroVectorResult[3]);
    const eq5 = parseInt(macroVectorResult[4]);
    const eq6 = parseInt(macroVectorResult[5]);

    const nextEq1 = lookup["".concat(eq1 + 1, eq2, eq3, eq4, eq5, eq6)];
    const nextEq2 = lookup["".concat(eq1, eq2 + 1, eq3, eq4, eq5, eq6)];

    // EQ3 与 EQ6 关联，需要合并计算
    let nextEq3eq6;
    let eq3eq6Path = "single";
    if (eq3 == 1 && eq6 == 1) {
        nextEq3eq6 = lookup["".concat(eq1, eq2, eq3 + 1, eq4, eq5, eq6)];
    } else if (eq3 == 0 && eq6 == 1) {
        nextEq3eq6 = lookup["".concat(eq1, eq2, eq3 + 1, eq4, eq5, eq6)];
    } else if (eq3 == 1 && eq6 == 0) {
        nextEq3eq6 = lookup["".concat(eq1, eq2, eq3, eq4, eq5, eq6 + 1)];
    } else if (eq3 == 0 && eq6 == 0) {
        const left = lookup["".concat(eq1, eq2, eq3, eq4, eq5, eq6 + 1)];
        const right = lookup["".concat(eq1, eq2, eq3 + 1, eq4, eq5, eq6)];
        if (left > right) {
            nextEq3eq6 = left;
        } else {
            nextEq3eq6 = right;
        }
        eq3eq6Path = "dual";
    } else {
        nextEq3eq6 = lookup["".concat(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)];
    }

    const nextEq4 = lookup["".concat(eq1, eq2, eq3, eq4 + 1, eq5, eq6)];
    const nextEq5 = lookup["".concat(eq1, eq2, eq3, eq4, eq5 + 1, eq6)];

    // 找到该宏向量下最严重的向量，用于计算严重度距离
    const maxVectors = [];
    const eq1Maxes = getEQMaxes(macroVectorResult, 1);
    const eq2Maxes = getEQMaxes(macroVectorResult, 2);
    const eq3eq6Maxes = getEQMaxes(macroVectorResult, 3)[macroVectorResult[5]];
    const eq4Maxes = getEQMaxes(macroVectorResult, 4);
    const eq5Maxes = getEQMaxes(macroVectorResult, 5);
    for (const eq1Max of eq1Maxes) {
        for (const eq2Max of eq2Maxes) {
            for (const eq3eq6Max of eq3eq6Maxes) {
                for (const eq4Max of eq4Maxes) {
                    for (const eq5Max of eq5Maxes) {
                        maxVectors.push(eq1Max + eq2Max + eq3eq6Max + eq4Max + eq5Max);
                    }
                }
            }
        }
    }

    const distances = {};
    let matchedMaxVector = null;
    for (let i = 0; i < maxVectors.length; i++) {
        const maxVector = maxVectors[i];
        const dAV = AV_levels[m(cvssSelected, "AV")] - AV_levels[extractValueMetric("AV", maxVector)];
        const dPR = PR_levels[m(cvssSelected, "PR")] - PR_levels[extractValueMetric("PR", maxVector)];
        const dUI = UI_levels[m(cvssSelected, "UI")] - UI_levels[extractValueMetric("UI", maxVector)];
        const dAC = AC_levels[m(cvssSelected, "AC")] - AC_levels[extractValueMetric("AC", maxVector)];
        const dAT = AT_levels[m(cvssSelected, "AT")] - AT_levels[extractValueMetric("AT", maxVector)];
        const dVC = VC_levels[m(cvssSelected, "VC")] - VC_levels[extractValueMetric("VC", maxVector)];
        const dVI = VI_levels[m(cvssSelected, "VI")] - VI_levels[extractValueMetric("VI", maxVector)];
        const dVA = VA_levels[m(cvssSelected, "VA")] - VA_levels[extractValueMetric("VA", maxVector)];
        const dSC = SC_levels[m(cvssSelected, "SC")] - SC_levels[extractValueMetric("SC", maxVector)];
        const dSI = SI_levels[m(cvssSelected, "SI")] - SI_levels[extractValueMetric("SI", maxVector)];
        const dSA = SA_levels[m(cvssSelected, "SA")] - SA_levels[extractValueMetric("SA", maxVector)];
        const dCR = CR_levels[m(cvssSelected, "CR")] - CR_levels[extractValueMetric("CR", maxVector)];
        const dIR = IR_levels[m(cvssSelected, "IR")] - IR_levels[extractValueMetric("IR", maxVector)];
        const dAR = AR_levels[m(cvssSelected, "AR")] - AR_levels[extractValueMetric("AR", maxVector)];

        // 与原实现一致：每轮先记录距离，未找到匹配时沿用最后一轮的值
        Object.assign(distances, {
            AV: dAV, PR: dPR, UI: dUI, AC: dAC, AT: dAT,
            VC: dVC, VI: dVI, VA: dVA, SC: dSC, SI: dSI, SA: dSA,
            CR: dCR, IR: dIR, AR: dAR
        });
        if ([dAV, dPR, dUI, dAC, dAT, dVC, dVI, dVA, dSC, dSI, dSA, dCR, dIR, dAR].some((v) => v < 0)) {
            continue;
        }
        matchedMaxVector = maxVector;
        break;
    }

    const d = Object.assign(
        { AV: 0, PR: 0, UI: 0, AC: 0, AT: 0, VC: 0, VI: 0, VA: 0, SC: 0, SI: 0, SA: 0, CR: 0, IR: 0, AR: 0 },
        distances
    );

    const distEq1 = d.AV + d.PR + d.UI;
    const distEq2 = d.AC + d.AT;
    const distEq3eq6 = d.VC + d.VI + d.VA + d.CR + d.IR + d.AR;
    const distEq4 = d.SC + d.SI + d.SA;
    const distEq5 = 0;

    const depthEq1 = maxSeverityData["eq1"][eq1];
    const depthEq2 = maxSeverityData["eq2"][eq2];
    const depthEq3eq6 = maxSeverityData["eq3eq6"][eq3][eq6];
    const depthEq4 = maxSeverityData["eq4"][eq4];
    const depthEq5 = maxSeverityData["eq5"][eq5];

    const buildRow = (key, value, next, depth, distance) => {
        const diff = (next === undefined || next === null || isNaN(base - next)) ? null : base - next;
        const ratio = diff === null ? null : distance / (depth * 0.1);
        const cut = diff === null ? 0 : diff * ratio;
        return {
            key, value,
            base,
            next: diff === null ? null : next,
            diff,
            depth,
            distance,
            ratio,
            cut
        };
    };

    const rows = [
        buildRow("EQ1", String(eq1), nextEq1, depthEq1, distEq1),
        buildRow("EQ2", String(eq2), nextEq2, depthEq2, distEq2),
        buildRow("EQ3+EQ6", eq3 + "/" + eq6, nextEq3eq6, depthEq3eq6, distEq3eq6),
        buildRow("EQ4", String(eq4), nextEq4, depthEq4, distEq4),
        buildRow("EQ5", String(eq5), nextEq5, depthEq5, distEq5)
    ];

    let existingLower = 0;
    let sum = 0;
    for (const row of rows) {
        if (row.diff !== null) {
            existingLower += 1;
            sum += row.cut;
        }
    }
    const mean = existingLower === 0 ? 0 : sum / existingLower;
    let final = base - mean;
    if (final < 0) final = 0.0;
    if (final > 10) final = 10.0;

    return {
        score: Math.round(final * 10) / 10,
        base,
        mean,
        rows,
        shortCircuit: false,
        macroVector: macroVectorResult,
        maxVector: matchedMaxVector,
        eq3eq6Path
    };
}
