// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause

const LANG_STORAGE_KEY = "cvss4-calculator-lang";
const RECORD_STORAGE_KEY = "cvss4-calculator-records";

// 指标类型展示顺序（仅影响排版，不影响评分）
const SECTION_ORDER = [
    { key: "Base Metrics", accent: "#10b981", accentDeep: "#047857" },
    { key: "Threat Metrics", accent: "#f59e0b", accentDeep: "#b45309" },
    { key: "Environmental (Modified Base Metrics)", accent: "#6366f1", accentDeep: "#4338ca" },
    { key: "Environmental (Security Requirements)", accent: "#8b5cf6", accentDeep: "#6d28d9" },
    { key: "Supplemental Metrics", accent: "#0ea5e9", accentDeep: "#0369a1" }
];

// 环境指标：修改后的基础指标 + 安全需求
const ENV_METRIC_KEYS = [
    "MAV", "MAC", "MAT", "MPR", "MUI",
    "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    "CR", "IR", "AR"
];

function detectInitialLang() {
    try {
        const stored = window.localStorage.getItem(LANG_STORAGE_KEY);
        if (stored === "zh" || stored === "en") {
            return stored;
        }
    } catch (e) {
        // localStorage 不可用时忽略
    }
    const nav = (navigator.language || "zh").toLowerCase();
    return nav.indexOf("zh") === 0 ? "zh" : "en";
}

function todayISO() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
}

function loadRecords() {
    try {
        const raw = window.localStorage.getItem(RECORD_STORAGE_KEY);
        const parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
    } catch (e) {
        return [];
    }
}

const app = Vue.createApp({
    data() {
        return {
            cvssConfigData: cvssConfig,
            maxComposedData: maxComposed,
            maxSeverityData: maxSeverity,
            expectedMetricOrder: expectedMetricOrder,
            cvssMacroVectorDetailsData: cvssMacroVectorDetails,
            cvssMacroVectorValuesData: cvssMacroVectorValues,
            showDetails: false,
            cvssSelected: null,
            lookup: cvssLookup_global,
            macroVector: null,
            lang: detectInitialLang(),
            toast: "",
            showReport: false,
            showTrace: false,
            records: loadRecords(),
            form: {
                name: "",
                id: "",
                date: todayISO(),
                asset: "",
                owner: "",
                description: "",
                actions: ""
            }
        }
    },
    methods: {
        // ---------- 国际化 ----------
        t(key) {
            return cvssUiText(this.lang, key);
        },
        setLang(lang) {
            if (lang !== "zh" && lang !== "en") {
                return;
            }
            this.lang = lang;
            try {
                window.localStorage.setItem(LANG_STORAGE_KEY, lang);
            } catch (e) {
                // 忽略存储失败
            }
        },
        sections() {
            const result = [];
            for (const item of SECTION_ORDER) {
                const data = this.cvssConfigData[item.key];
                if (data) {
                    result.push({ key: item.key, accent: item.accent, accentDeep: item.accentDeep, data: data });
                }
            }
            return result;
        },
        typeTitle(key) {
            return cvssTypeLabel(this.lang, key).title;
        },
        typeDesc(key) {
            return cvssTypeLabel(this.lang, key).desc;
        },
        groupLabel(name) {
            return cvssGroupLabel(this.lang, name);
        },
        metricName(metricData, fullName) {
            return cvssMetricName(this.lang, metricData.short, fullName);
        },
        metricTip(metricData, fullName) {
            const tip = cvssMetricTip(this.lang, metricData.short, metricData.tooltip);
            return tip || cvssMetricName(this.lang, metricData.short, fullName);
        },
        optionName(metricData, optionData, optionKey) {
            return cvssOptionName(this.lang, metricData.short, optionData.value, optionKey);
        },
        optionTip(metricData, optionData) {
            return cvssOptionTip(this.lang, metricData.short, optionData.value, optionData.tooltip);
        },
        optionEntries(metricData) {
            return Object.entries(metricData.options).filter(([name]) => !!name);
        },
        // 取值名称与短码相同时不重复展示短码（如 Provider Urgency 的 Clear/Green/Amber/Red）
        showOptCode(metricData, optionData, optionKey) {
            const label = this.optionName(metricData, optionData, optionKey);
            return String(label).toLowerCase() !== String(optionData.value).toLowerCase();
        },
        macroLabel(key) {
            return cvssMacroLabel(this.lang, key);
        },
        macroValue(key) {
            return cvssMacroValue(this.lang, key);
        },
        severityText() {
            return cvssSeverityLabel(this.lang, this.qualScore);
        },
        fillLabel(fill) {
            if (fill === "consumer") {
                return this.t("fillByConsumer");
            }
            return this.t("fillBySupplier");
        },
        isOptionalSection(key) {
            return key === "Supplemental Metrics" || key.indexOf("Environmental (Security") === 0;
        },

        // ---------- 三个口径分数与数值构成 ----------
        selectionFor(kind) {
            const selection = Object.assign({}, this.cvssSelected || {});
            if (kind === "base") {
                selection.E = "X";
                for (const key of ENV_METRIC_KEYS) {
                    selection[key] = "X";
                }
            } else if (kind === "threat") {
                for (const key of ENV_METRIC_KEYS) {
                    selection[key] = "X";
                }
            } else if (kind === "env") {
                selection.E = "X";
            }
            return selection;
        },
        scoreOf(selection) {
            const mv = macroVector(selection);
            return cvss_score(selection, this.lookup, this.maxSeverityData, mv);
        },
        levelBands() {
            return [
                { cls: "sev-none", label: this.t("levelNone"), range: this.t("levelNoneRange") },
                { cls: "sev-low", label: this.t("levelLow"), range: this.t("levelLowRange") },
                { cls: "sev-medium", label: this.t("levelMedium"), range: this.t("levelMediumRange") },
                { cls: "sev-high", label: this.t("levelHigh"), range: this.t("levelHighRange") },
                { cls: "sev-critical", label: this.t("levelCritical"), range: this.t("levelCriticalRange") }
            ];
        },
        // 报告中的处置建议：用户填写优先，否则按等级自动生成
        adviceLines() {
            const manual = (this.form.actions || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
            if (manual.length) {
                return manual;
            }
            return cvssAdviceList(this.lang, this.qualScore);
        },
        formatDate(value) {
            if (!value) {
                return "—";
            }
            const parts = String(value).split("-");
            if (parts.length !== 3) {
                return value;
            }
            return parts[0] + "/" + parts[1] + "/" + parts[2];
        },
        formatNumber(value, digits) {
            if (value === null || value === undefined || isNaN(value)) {
                return "—";
            }
            return Number(value).toFixed(digits === undefined ? 1 : digits);
        },
        formatRatio(value) {
            if (value === null || value === undefined || isNaN(value)) {
                return "—";
            }
            return Number(value).toFixed(3);
        },
        formatCut(value) {
            if (value === null || value === undefined || isNaN(value) || Math.abs(value) < 0.0005) {
                return "0";
            }
            return Number(value).toFixed(3);
        },

        // ---------- 交互 ----------
        buttonClass(isPrimary) {
            return isPrimary ? "opt is-active" : "opt";
        },
        showToast(message) {
            this.toast = message;
            window.clearTimeout(this._toastTimer);
            this._toastTimer = window.setTimeout(() => {
                this.toast = "";
            }, 1800);
        },
        copyText(text, successMessage) {
            const done = () => this.showToast(successMessage);
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(done, () => this.legacyCopy(text, done));
                return;
            }
            this.legacyCopy(text, done);
        },
        legacyCopy(text, done) {
            const area = document.createElement("textarea");
            area.value = text;
            area.setAttribute("readonly", "");
            area.style.position = "fixed";
            area.style.opacity = "0";
            document.body.appendChild(area);
            area.select();
            try {
                document.execCommand("copy");
                done();
            } catch (e) {
                console.log("Copy failed", e);
            }
            document.body.removeChild(area);
        },
        copyVector() {
            this.copyText(this.vector, this.t("copied"));
            window.location.hash = this.vector;
        },
        copyLink() {
            this.copyText(window.location.href, this.t("linkCopied"));
        },
        onButton(metric, value) {
            this.cvssSelected[metric] = value;
            window.location.hash = this.vector;
        },
        setButtonsToVector(vector) {
            this.resetSelected();
            const metrics = vector.split("/");
            // 去掉 hash 与 CVSS v4.0 前缀
            const prefix = metrics[0].slice(1);
            if (prefix != "CVSS:4.0") {
                console.log("Error invalid vector, missing CVSS v4.0 prefix");
                return;
            }
            metrics.shift();

            // 先校验向量合规性
            const toSelect = {};
            let oi = 0;
            for (const entry of metrics) {
                const [key, value] = entry.split(":");

                let expected = Object.entries(this.expectedMetricOrder)[oi++];
                while (true) {
                    // 超出可接受的指标顺序，说明向量无效
                    if (expected == undefined) {
                        console.log("Error invalid vector, too many metric values");
                        return;
                    }
                    if (key != expected[0]) {
                        // 缺失的指标若属于必填的基础指标组（共 11 项），向量无效
                        if (oi <= 11) {
                            console.log("Error invalid vector, missing mandatory metrics");
                            return;
                        }
                        expected = Object.entries(this.expectedMetricOrder)[oi++];
                        continue;
                    }
                    break;
                }
                // 取值必须属于该指标的合法取值（大小写敏感）
                if (!expected[1].includes(value)) {
                    console.log("Error invalid vector, for key " + key + ", value " + value + " is not in " + expected[1]);
                    return;
                }
                if (key in this.cvssSelected) {
                    toSelect[key] = value;
                }
            }

            // 校验通过后才应用
            for (const key in toSelect) {
                this.cvssSelected[key] = toSelect[key];
            }
            this.macroVector = macroVector(this.cvssSelected);
        },
        onReset() {
            window.location.hash = "";
            this.setButtonsToVector("");
        },
        resetSelected() {
            this.cvssSelected = {};
            for (const metricTypeData of Object.values(this.cvssConfigData)) {
                for (const metricGroupData of Object.values(metricTypeData.metric_groups)) {
                    for (const metricData of Object.values(metricGroupData)) {
                        this.cvssSelected[metricData.short] = metricData.selected;
                    }
                }
            }
        },

        // ---------- 弹窗 ----------
        syncScrollLock() {
            document.body.classList.toggle("no-scroll", !!(this.showReport || this.showTrace));
        },
        openReport() {
            if (!this.form.date) {
                this.form.date = todayISO();
            }
            this.showReport = true;
        },
        closeReport() {
            this.showReport = false;
        },
        openTrace() {
            this.showTrace = true;
        },
        closeTrace() {
            this.showTrace = false;
        },

        // ---------- 评估报告 ----------
        buildRecord() {
            return {
                name: (this.form.name || "").trim(),
                id: (this.form.id || "").trim(),
                date: this.form.date,
                asset: (this.form.asset || "").trim(),
                owner: (this.form.owner || "").trim(),
                description: (this.form.description || "").trim(),
                actions: (this.form.actions || "").trim(),
                advice: this.adviceLines(),
                score: this.score,
                severity: this.qualScore,
                severityLabel: this.severityText(),
                baseScore: this.baseScore,
                threatScore: this.threatScore,
                envScore: this.envScore,
                nomenclature: this.nomenclature,
                macroVector: this.macroVector,
                vector: this.vector,
                lang: this.lang,
                generatedAt: new Date().toISOString()
            };
        },
        buildMarkdown() {
            const rec = this.buildRecord();
            const sep = this.lang === "zh" ? "：" : ": ";
            const lines = [];
            lines.push("# " + this.t("reportTitle"));
            lines.push("");
            if (rec.name) lines.push("- " + this.t("fName") + sep + rec.name);
            if (rec.id) lines.push("- " + this.t("fId") + sep + rec.id);
            lines.push("- " + this.t("fDate") + sep + this.formatDate(rec.date));
            if (rec.asset) lines.push("- " + this.t("fAsset") + sep + rec.asset);
            if (rec.owner) lines.push("- " + this.t("fOwner") + sep + rec.owner);
            lines.push("");
            lines.push("## " + this.t("scoreLabel"));
            lines.push("");
            lines.push("- " + rec.nomenclature + " · " + this.t("scoreLabel") + sep + rec.score + " (" + rec.severityLabel + ")");
            lines.push("- " + this.t("baseScore") + sep + rec.baseScore);
            lines.push("- " + this.t("threatScore") + sep + rec.threatScore);
            lines.push("- " + this.t("envScore") + sep + rec.envScore);
            lines.push("- " + this.t("macroVectorLabel") + sep + rec.macroVector);
            lines.push("- " + this.t("vectorLabel") + sep + rec.vector);
            if (rec.description) {
                lines.push("");
                lines.push("## " + this.t("fDesc"));
                lines.push("");
                lines.push(rec.description);
            }
            lines.push("");
            lines.push("## " + this.t("repAdvice"));
            lines.push("");
            rec.advice.forEach((item, index) => {
                lines.push(index + 1 + ". " + item);
            });
            lines.push("");
            lines.push("## " + this.t("repNotes"));
            lines.push("");
            lines.push(this.t("reportNote"));
            return lines.join("\n");
        },
        copyMarkdown() {
            this.copyText(this.buildMarkdown(), this.t("mdCopied"));
        },
        downloadJson() {
            const rec = this.buildRecord();
            const blob = new Blob([JSON.stringify(rec, null, 2)], { type: "application/json;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            const stamp = (rec.date || todayISO()).replace(/-/g, "");
            link.href = url;
            link.download = "cvss4-report-" + stamp + ".json";
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            window.setTimeout(() => URL.revokeObjectURL(url), 3000);
            this.showToast(this.t("jsonDownloaded"));
        },
        saveRecord() {
            const rec = this.buildRecord();
            this.records = [rec].concat(this.records).slice(0, 50);
            try {
                window.localStorage.setItem(RECORD_STORAGE_KEY, JSON.stringify(this.records));
                this.showToast(this.t("savedOk"));
            } catch (e) {
                this.showToast(this.t("savedOk"));
            }
        },
        printReport() {
            window.print();
        }
    },
    computed: {
        vector() {
            let value = "CVSS:4.0";
            if (!this.cvssSelected) {
                return value;
            }
            for (const metric in this.expectedMetricOrder) {
                const selected = this.cvssSelected[metric];
                if (selected != "X") {
                    value = value.concat("/" + metric + ":" + selected);
                }
            }
            return value;
        },
        score() {
            if (!this.cvssSelected) {
                return 0;
            }
            return cvss_score(
                this.cvssSelected,
                this.lookup,
                this.maxSeverityData,
                this.macroVector);
        },
        qualScore() {
            if (this.score == 0) {
                return "None";
            }
            else if (this.score < 4.0) {
                return "Low";
            }
            else if (this.score < 7.0) {
                return "Medium";
            }
            else if (this.score < 9.0) {
                return "High";
            }
            else {
                return "Critical";
            }
        },
        sevClass() {
            return "sev-" + String(this.qualScore).toLowerCase();
        },
        scorePercent() {
            const pct = (Number(this.score) / 10) * 100;
            return Math.min(100, Math.max(0, pct));
        },
        sectionList() {
            return this.sections();
        },
        baseScore() {
            return this.scoreOf(this.selectionFor("base"));
        },
        threatScore() {
            return this.scoreOf(this.selectionFor("threat"));
        },
        envScore() {
            return this.scoreOf(this.selectionFor("env"));
        },
        // CVSS-B / BT / BE / BTE：由实际填写的指标类别决定
        nomenclature() {
            if (!this.cvssSelected) {
                return "CVSS-B";
            }
            const hasThreat = this.cvssSelected.E && this.cvssSelected.E !== "X";
            const hasEnv = ENV_METRIC_KEYS.some((key) => this.cvssSelected[key] && this.cvssSelected[key] !== "X");
            if (hasThreat && hasEnv) return "CVSS-BTE";
            if (hasThreat) return "CVSS-BT";
            if (hasEnv) return "CVSS-BE";
            return "CVSS-B";
        },
        trace() {
            if (!this.cvssSelected) {
                return { score: 0, base: 0, mean: 0, rows: [], shortCircuit: true };
            }
            const mv = this.macroVector || macroVector(this.cvssSelected);
            return cvssScoreTrace(
                this.cvssSelected,
                this.lookup,
                this.maxSeverityData,
                mv);
        },
        traceRows() {
            return (this.trace && this.trace.rows) || [];
        },
        reportMeta() {
            const date = this.formatDate(this.form.date);
            const label = this.lang === "zh" ? "评估日期 " : "Evaluated ";
            return "CVSS v4.0 · " + this.nomenclature + " · " + label + date;
        }
    },
    watch: {
        // 保证宏观向量始终与当前选择一致（与原实现 hashchange 流程结果等价）
        cvssSelected: {
            deep: true,
            handler(value) {
                if (value) {
                    this.macroVector = macroVector(value);
                }
            }
        },
        lang: {
            immediate: true,
            handler(value) {
                document.documentElement.setAttribute("lang", cvssUiText(value, "htmlLang"));
                document.title = cvssUiText(value, "docTitle");
            }
        },
        showReport(value) {
            this.syncScrollLock();
            if (value) {
                this.$nextTick(() => {
                    const first = document.querySelector(".report-form input");
                    if (first) first.focus();
                });
            }
        },
        showTrace() {
            this.syncScrollLock();
        }
    },
    beforeMount() {
        this.resetSelected();
    },
    mounted() {
        this.setButtonsToVector(window.location.hash);
        window.addEventListener("hashchange", () => {
            this.setButtonsToVector(window.location.hash);
        });
        window.addEventListener("keydown", (event) => {
            if (event.key === "Escape") {
                this.showReport = false;
                this.showTrace = false;
            }
        });
    }
});

app.mount("#app");
