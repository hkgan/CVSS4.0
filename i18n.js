// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
//
// CVSS v4.0 计算器 国际化文案 / Internationalization resources
// 说明：本文件只提供界面文案翻译，不参与任何评分计算。
// Note: text resources only. No scoring logic lives here.

// ---------------------------------------------------------------------------
// 界面文案 UI strings
// ---------------------------------------------------------------------------
const CVSS_UI = {
  zh: {
    htmlLang: "zh-CN",
    docTitle: "CVSS v4.0 通用漏洞评分计算器",
    appTitle: "通用漏洞评分系统",
    appSubtitle: "CVSS v4.0 在线计算器",
    appBadge: "v4.0",
    reset: "重置",
    langLabel: "语言",
    copyTip: "点击复制向量字符串",
    copyLabel: "复制",
    copied: "已复制到剪贴板",
    scoreLabel: "CVSS v4.0 评分",
    showDetails: "展开评分细节",
    hideDetails: "收起评分细节",
    macroVector: "宏观向量",
    sectionSummary: "评分概览",
    reference:
      "将鼠标悬停在指标名称或指标取值上，可查看 CVSS v4.0 官方规范文档中的要点说明。规范全文、用户指南、已评分漏洞示例、常见问题（FAQ），以及各版本 CVSS 的 JSON / XML 数据表示，均可在 FIRST 官方网站获取。",
    fillBy: "该分组通常由供应商填写",
    fillByConsumer: "该分组通常由使用方填写",
    fillBySupplier: "该分组通常由供应商填写",
    optionalNote: "可选项，未定义时不参与评分",
    basedOn: "评分依据",
    severityNone: "无",
    severityLow: "低危",
    severityMedium: "中危",
    severityHigh: "高危",
    severityCritical: "严重",
    vectorLabel: "向量字符串",
    vectorShort: "向量",
    metricCount: "指标",
    defaultSameAsBase: "该取值的定义与基础指标中同名取值一致。",
    metricTooltipHint: "查看指标说明",
    unspecified: "未定义",
    footerNote: "评分算法源自 FIRST CVSS v4.0 官方参考实现，结果与官方计算器一致。",
    footerLinks: "官方资源",
    linkSpec: "规范文档",
    linkUserGuide: "用户指南",
    linkExamples: "评分示例",
    linkFaq: "常见问题",

    // 评分卡 / Score card
    baseScore: "基础分",
    threatScore: "威胁分",
    envScore: "环境分",
    genReport: "生成评估报告",
    copyLink: "复制链接",
    linkCopied: "链接已复制",
    macroVectorLabel: "宏向量",
    nomenclatureLabel: "数值构成",
    nomenclatureHint:
      "CVSS-B 仅基础指标；CVSS-BT 含威胁指标；CVSS-BE 含环境指标；CVSS-BTE 同时含威胁与环境指标。",
    viewCalc: "查看计算过程",
    levelLegend: "评分等级",
    levelNone: "无",
    levelLow: "低",
    levelMedium: "中",
    levelHigh: "高",
    levelCritical: "严重",
    levelNoneRange: "0.0",
    levelLowRange: "0.1 - 3.9",
    levelMediumRange: "4.0 - 6.9",
    levelHighRange: "7.0 - 8.9",
    levelCriticalRange: "9.0 - 10.0",

    // 评估报告 / Assessment report
    reportTitle: "漏洞评估记录",
    fName: "漏洞名称",
    fNamePh: "例如：Apache Log4j2 远程代码执行",
    fId: "编号 / CVE",
    fIdPh: "CVE-2021-44228",
    fDate: "评估日期",
    fAsset: "受影响资产",
    fAssetPh: "例如：对外门户系统（等保三级）",
    fOwner: "评估人 / 单位",
    fOwnerPh: "例如：安全运营中心",
    fDesc: "漏洞描述与影响",
    fDescPh: "简述漏洞成因、受影响组件与业务影响",
    fAction: "已采取 / 建议措施",
    fActionPh: "留空将按严重度自动生成处置建议",
    reportHint: "评估记录保存在本机浏览器（localStorage），不会上传任何服务器。",
    repAdvice: "处置建议",
    repNotes: "说明",
    reportNote:
      "评分为 CVSS v4.0 技术严重度量化结果，未包含资产暴露面与既有防护。风险处置应结合业务影响与威胁情报综合判断。",
    copyMd: "复制 Markdown",
    downloadJson: "下载 JSON",
    saveRecord: "保存记录",
    printPdf: "打印 / 导出 PDF",
    savedOk: "评估记录已保存",
    mdCopied: "Markdown 已复制",
    jsonDownloaded: "JSON 已下载",
    close: "关闭",

    // 计算过程 / Calculation trace
    traceTitle: "评分计算过程",
    traceIntro:
      "CVSS v4.0 先将向量归入宏向量（MacroVector），再按各等价集（EQ）的严重度距离做线性插值。下表为该向量的完整计算过程。",
    traceColEq: "等价集",
    traceColValue: "取值",
    traceColBase: "宏向量基准分",
    traceColNext: "下一级基准分",
    traceColDiff: "最大评分差",
    traceColDepth: "深度",
    traceColDistance: "严重度距离",
    traceColRatio: "比例",
    traceColCut: "扣减",
    traceResult: "最终评分",
    traceNote:
      "当前分 = 宏向量基准分 − 各等价集「最大评分差 × 比例」的均值，四舍五入保留一位小数。比例为 0 表示当前向量已处于该等价集的最高严重度位置。",
    traceFoot:
      "EQ1 可利用性（AV/PR/UI）· EQ2 攻击复杂度与条件（AC/AT）· EQ3 受影响系统影响（VC/VI/VA）· EQ4 后续系统影响（SC/SI/SA）· EQ5 利用成熟度（E）· EQ6 安全需求（CR/IR/AR）。",
    traceZero: "所有影响类指标均为无（N），评分直接归零，无需宏向量插值。",
  },
  en: {
    htmlLang: "en",
    docTitle: "Common Vulnerability Scoring System v4.0 Calculator",
    appTitle: "Common Vulnerability Scoring System",
    appSubtitle: "CVSS v4.0 Calculator",
    appBadge: "v4.0",
    reset: "Reset",
    langLabel: "Language",
    copyTip: "Click to copy the vector string",
    copyLabel: "Copy",
    copied: "Copied to clipboard",
    scoreLabel: "CVSS v4.0 Score",
    showDetails: "Show details",
    hideDetails: "Hide details",
    macroVector: "Macro vector",
    sectionSummary: "Score summary",
    reference:
      "Hover over metric names and metric values for a summary of the information in the official CVSS v4.0 Specification Document. The Specification, a User Guide, an Examples document of scored vulnerabilities, a set of FAQ, and JSON / XML Data Representations for all versions of CVSS are available from FIRST.",
    fillBy: "This category should be filled by the supplier",
    fillByConsumer: "This category should be filled by the consumer",
    fillBySupplier: "This category should be filled by the supplier",
    optionalNote: "Optional metrics; not scored when left undefined",
    basedOn: "Based on",
    severityNone: "None",
    severityLow: "Low",
    severityMedium: "Medium",
    severityHigh: "High",
    severityCritical: "Critical",
    vectorLabel: "Vector string",
    vectorShort: "Vector",
    metricCount: "metrics",
    defaultSameAsBase: "This value has the same definition as the Base Metric value above.",
    metricTooltipHint: "Show metric description",
    unspecified: "Not Defined",
    footerNote:
      "Scoring algorithm derived from the official FIRST CVSS v4.0 reference implementation. Results match the official calculator.",
    footerLinks: "Official resources",
    linkSpec: "Specification",
    linkUserGuide: "User Guide",
    linkExamples: "Examples",
    linkFaq: "FAQ",

    baseScore: "Base score",
    threatScore: "Threat score",
    envScore: "Environmental",
    genReport: "Generate report",
    copyLink: "Copy link",
    linkCopied: "Link copied",
    macroVectorLabel: "MacroVector",
    nomenclatureLabel: "Nomenclature",
    nomenclatureHint:
      "CVSS-B: Base only; CVSS-BT: Base + Threat; CVSS-BE: Base + Environmental; CVSS-BTE: Base + Threat + Environmental.",
    viewCalc: "View calculation",
    levelLegend: "Severity bands",
    levelNone: "None",
    levelLow: "Low",
    levelMedium: "Medium",
    levelHigh: "High",
    levelCritical: "Critical",
    levelNoneRange: "0.0",
    levelLowRange: "0.1 - 3.9",
    levelMediumRange: "4.0 - 6.9",
    levelHighRange: "7.0 - 8.9",
    levelCriticalRange: "9.0 - 10.0",

    reportTitle: "Vulnerability assessment record",
    fName: "Vulnerability",
    fNamePh: "e.g. Apache Log4j2 remote code execution",
    fId: "ID / CVE",
    fIdPh: "CVE-2021-44228",
    fDate: "Assessment date",
    fAsset: "Affected asset",
    fAssetPh: "e.g. Public portal (Classified Protection Level 3)",
    fOwner: "Assessor / Team",
    fOwnerPh: "e.g. Security Operations Center",
    fDesc: "Description and impact",
    fDescPh: "Brief root cause, affected component and business impact",
    fAction: "Actions taken / recommended",
    fActionPh: "Leave blank to auto-generate advice from severity",
    reportHint:
      "Records are stored in this browser only (localStorage). Nothing is uploaded to any server.",
    repAdvice: "Recommended actions",
    repNotes: "Notes",
    reportNote:
      "The score quantifies technical severity per CVSS v4.0 and does not include asset exposure or existing defenses. Remediation decisions should also weigh business impact and threat intelligence.",
    copyMd: "Copy Markdown",
    downloadJson: "Download JSON",
    saveRecord: "Save record",
    printPdf: "Print / Export PDF",
    savedOk: "Record saved",
    mdCopied: "Markdown copied",
    jsonDownloaded: "JSON downloaded",
    close: "Close",

    traceTitle: "Score calculation",
    traceIntro:
      "CVSS v4.0 first maps the vector to a MacroVector, then interpolates linearly using the severity distance of each equivalence set (EQ). The table below shows the full calculation for this vector.",
    traceColEq: "EQ",
    traceColValue: "Value",
    traceColBase: "MacroVector score",
    traceColNext: "Next lower score",
    traceColDiff: "Max difference",
    traceColDepth: "Depth",
    traceColDistance: "Severity distance",
    traceColRatio: "Ratio",
    traceColCut: "Deduction",
    traceResult: "Final score",
    traceNote:
      "Final score = MacroVector score − mean of (max difference × ratio) across all EQs, rounded to one decimal. A ratio of 0 means the vector already sits at the most severe position of that EQ.",
    traceFoot:
      "EQ1 Exploitability (AV/PR/UI) · EQ2 Complexity & requirements (AC/AT) · EQ3 Vulnerable system impact (VC/VI/VA) · EQ4 Subsequent system impact (SC/SI/SA) · EQ5 Exploit maturity (E) · EQ6 Security requirements (CR/IR/AR).",
    traceZero:
      "All impact metrics are None (N), so the score is zero without MacroVector interpolation.",
  },
};

// 宏观向量维度 / Macro vector dimensions
const CVSS_MACRO_LABELS = {
  zh: {
    Exploitability: "可利用性",
    Complexity: "复杂度",
    "Vulnerable system": "受影响系统",
    "Subsequent system": "后续系统",
    Exploitation: "利用情况",
    "Security requirements": "安全需求",
  },
  en: {},
};

// 宏观向量取值 / Macro vector values
const CVSS_MACRO_VALUES = {
  zh: { High: "高", Medium: "中", Low: "低", None: "无" },
  en: {},
};

// 指标类型 / Metric categories
const CVSS_TYPE_LABELS = {
  zh: {
    "Base Metrics": { title: "基础指标", desc: "漏洞固有的、不随环境变化的本质属性" },
    "Threat Metrics": { title: "威胁指标", desc: "反映漏洞在当前时间点的实际被利用情况" },
    "Environmental (Modified Base Metrics)": {
      title: "环境指标 · 基础指标修正",
      desc: "按用户环境覆盖基础指标的取值",
    },
    "Environmental (Security Requirements)": {
      title: "环境指标 · 安全需求",
      desc: "按资产对业务的重要程度调整权重",
    },
    "Supplemental Metrics": { title: "补充指标", desc: "提供额外上下文，不影响最终评分" },
  },
  en: {},
};

// 指标分组 / Metric groups
const CVSS_GROUP_LABELS = {
  zh: {
    "Exploitability Metrics": "可利用性指标",
    "Vulnerable System Impact Metrics": "受影响系统影响指标",
    "Subsequent System Impact Metrics": "后续系统影响指标",
  },
  en: {},
};

// 指标名称（按短码）/ Metric names by short code
const CVSS_METRIC_NAMES = {
  zh: {
    AV: "攻击向量",
    AC: "攻击复杂度",
    AT: "攻击前置条件",
    PR: "所需权限",
    UI: "用户交互",
    VC: "机密性影响",
    VI: "完整性影响",
    VA: "可用性影响",
    SC: "后续系统机密性",
    SI: "后续系统完整性",
    SA: "后续系统可用性",
    E: "利用成熟度",
    CR: "机密性要求",
    IR: "完整性要求",
    AR: "可用性要求",
    MAV: "攻击向量",
    MAC: "攻击复杂度",
    MAT: "攻击前置条件",
    MPR: "所需权限",
    MUI: "用户交互",
    MVC: "机密性影响",
    MVI: "完整性影响",
    MVA: "可用性影响",
    MSC: "后续系统机密性",
    MSI: "后续系统完整性",
    MSA: "后续系统可用性",
    S: "安全性影响",
    AU: "可自动化利用",
    R: "恢复能力",
    V: "价值密度",
    RE: "漏洞响应工作量",
    U: "厂商紧急度",
  },
  en: {},
};

// 取值名称（按 短码:取值）/ Option names by "short:value"
const CVSS_OPTION_NAMES = {
  zh: {
    "AV:N": "网络",
    "AV:A": "相邻网络",
    "AV:L": "本地",
    "AV:P": "物理",
    "AC:L": "低",
    "AC:H": "高",
    "AT:N": "无",
    "AT:P": "存在",
    "PR:N": "无",
    "PR:L": "低",
    "PR:H": "高",
    "UI:N": "无",
    "UI:P": "被动",
    "UI:A": "主动",
    "VC:H": "高",
    "VC:L": "低",
    "VC:N": "无",
    "VI:H": "高",
    "VI:L": "低",
    "VI:N": "无",
    "VA:H": "高",
    "VA:L": "低",
    "VA:N": "无",
    "SC:H": "高",
    "SC:L": "低",
    "SC:N": "无",
    "SI:H": "高",
    "SI:L": "低",
    "SI:N": "无",
    "SA:H": "高",
    "SA:L": "低",
    "SA:N": "无",
    "E:X": "未定义",
    "E:A": "已遭利用",
    "E:P": "公开 PoC",
    "E:U": "无公开 PoC",
    "CR:X": "未定义",
    "CR:H": "高",
    "CR:M": "中",
    "CR:L": "低",
    "IR:X": "未定义",
    "IR:H": "高",
    "IR:M": "中",
    "IR:L": "低",
    "AR:X": "未定义",
    "AR:H": "高",
    "AR:M": "中",
    "AR:L": "低",
    "MAV:X": "未定义",
    "MAV:N": "网络",
    "MAV:A": "相邻网络",
    "MAV:L": "本地",
    "MAV:P": "物理",
    "MAC:X": "未定义",
    "MAC:L": "低",
    "MAC:H": "高",
    "MAT:X": "未定义",
    "MAT:N": "无",
    "MAT:P": "存在",
    "MPR:X": "未定义",
    "MPR:N": "无",
    "MPR:L": "低",
    "MPR:H": "高",
    "MUI:X": "未定义",
    "MUI:N": "无",
    "MUI:P": "被动",
    "MUI:A": "主动",
    "MVC:X": "未定义",
    "MVC:H": "高",
    "MVC:L": "低",
    "MVC:N": "无",
    "MVI:X": "未定义",
    "MVI:H": "高",
    "MVI:L": "低",
    "MVI:N": "无",
    "MVA:X": "未定义",
    "MVA:H": "高",
    "MVA:L": "低",
    "MVA:N": "无",
    "MSC:X": "未定义",
    "MSC:H": "高",
    "MSC:L": "低",
    "MSC:N": "无",
    "MSI:X": "未定义",
    "MSI:S": "安全影响",
    "MSI:H": "高",
    "MSI:L": "低",
    "MSI:N": "无",
    "MSA:X": "未定义",
    "MSA:S": "安全影响",
    "MSA:H": "高",
    "MSA:L": "低",
    "MSA:N": "无",
    "S:X": "未定义",
    "S:N": "可忽略",
    "S:P": "存在",
    "AU:X": "未定义",
    "AU:N": "否",
    "AU:Y": "是",
    "R:X": "未定义",
    "R:A": "自动",
    "R:U": "用户介入",
    "R:I": "不可恢复",
    "V:X": "未定义",
    "V:D": "分散",
    "V:C": "集中",
    "RE:X": "未定义",
    "RE:L": "低",
    "RE:M": "中",
    "RE:H": "高",
    "U:X": "未定义",
  },
  en: {},
};

// 指标说明 / Metric descriptions
const CVSS_METRIC_TIPS = {
  zh: {
    AV: "描述漏洞可被利用的途径与距离。攻击者越能远程（逻辑上或物理上）触及受影响系统，该指标取值与最终严重等级越高。",
    AC: "描述攻击者为获取可用利用而需主动规避或绕过系统内建安全增强措施的可测量动作。无需针对目标定制即可成功的漏洞，复杂度更低。",
    AT: "描述触发攻击所依赖的部署与运行前置条件。这类条件的目的并非专门防御攻击，而是系统部署与运行方式自然产生的结果。",
    PR: "描述攻击者在成功利用漏洞之前必须持有的权限级别。攻击者自行获取账号凭证的方式不在该指标考察范围内。",
    UI: "描述除攻击者之外，是否需要其他人员参与才能成功破坏系统。用于判断漏洞能否仅凭攻击者意志即可利用。",
    VC: "衡量成功利用漏洞对受影响系统所管理信息的机密性造成的影响。",
    VI: "衡量成功利用漏洞对受影响系统信息完整性的影响。攻击者未授权篡改系统数据即构成完整性受损。",
    VA: "衡量成功利用漏洞对受影响系统自身可用性的影响，例如网络服务、数据库、邮件等资源是否仍可访问。",
    SC: "衡量成功利用漏洞对后续系统所管理信息的机密性造成的影响。",
    SI: "衡量成功利用漏洞对后续系统信息完整性的影响。后续系统也可能涉及对人身的影响。",
    SA: "衡量成功利用漏洞对后续系统自身可用性的影响。",
    E: "衡量漏洞被实际攻击的可能性，依据当前利用技术状态、利用代码公开程度或是否已存在在野利用。该指标由使用方根据威胁情报填写。",
    CR: "使用方可依据资产对组织的重要程度调整机密性权重。若资产的机密性最为关键，可提高机密性指标相对完整性、可用性的权重。",
    IR: "使用方可依据资产对组织的重要程度调整完整性权重。",
    AR: "使用方可依据资产对组织的重要程度调整可用性权重。",
    MAV: "用于由使用方按自身环境特征覆盖基础指标取值。此处描述漏洞可被利用的途径与距离。",
    MAC: "用于由使用方按自身环境特征覆盖基础指标取值。此处描述攻击者需规避或绕过内建安全措施的可测量动作。",
    MAT: "用于由使用方按自身环境特征覆盖基础指标取值。此处描述触发攻击所依赖的部署与运行前置条件。",
    MPR: "用于由使用方按自身环境特征覆盖基础指标取值。此处描述攻击者成功利用前必须持有的权限级别。",
    MUI: "用于由使用方按自身环境特征覆盖基础指标取值。此处描述是否需要其他人员参与才能成功破坏系统。",
    MVC: "用于由使用方按自身环境特征覆盖基础指标取值。此处衡量对受影响系统机密性的影响。",
    MVI: "用于由使用方按自身环境特征覆盖基础指标取值。此处衡量对受影响系统完整性的影响。",
    MVA: "用于由使用方按自身环境特征覆盖基础指标取值。此处衡量对受影响系统可用性的影响。",
    MSC: "用于由使用方按自身环境特征覆盖基础指标取值。此处衡量对后续系统机密性的影响。",
    MSI: "用于由使用方按自身环境特征覆盖基础指标取值。此处衡量对后续系统完整性的影响。",
    MSA: "用于由使用方按自身环境特征覆盖基础指标取值。此处衡量对后续系统可用性的影响。",
    S: "当系统具有明确的安全相关的预期用途时，利用其中的漏洞可能带来安全性影响，可通过补充指标表达。未填写该指标并不代表不存在安全性相关影响。",
    AU: "衡量攻击者能否将该漏洞的利用过程自动化，并批量作用于多个目标（依据杀伤链的侦察、武器化、投递、利用四个步骤）。",
    R: "描述系统在遭受攻击后，从性能与可用性角度恢复服务的韧性。",
    V: "描述攻击者通过单次利用事件所能控制的资源规模。",
    RE: "为使用方提供补充信息，说明在其基础设施中对已部署产品与服务的漏洞做出初步响应所需的困难程度，便于安排缓解与修复计划。",
    U: "可选的透明传递型补充指标，用于纳入供应商自身给出的额外评估结论。",
  },
  en: {},
};

// 取值说明 / Option descriptions
const CVSS_OPTION_TIPS = {
  zh: {
    "AV:N": "受影响系统绑定于网络协议栈，攻击者来源范围最广，可来自其他网络乃至整个互联网，即通常所说的“可远程利用”。",
    "AV:A": "受影响系统绑定于协议栈，但攻击在协议层面被限制在逻辑相邻的拓扑内，例如同一共享邻近范围（蓝牙、NFC、802.11）或同一逻辑网段、受限管理域。",
    "AV:L": "受影响系统未绑定网络协议栈，攻击者通过读写/执行能力发起攻击，例如本地终端、SSH 终端模拟，或诱导其他用户打开恶意文档。",
    "AV:P": "攻击需要攻击者物理接触或操作受影响系统，接触可以是短暂的，也可以是持续的。",
    "AC:L": "攻击者无需采取任何可测量的动作即可利用漏洞，无需针对目标做定制规避，可预期对受影响系统重复成功。",
    "AC:H": "成功攻击依赖规避或绕过已部署的安全增强技术，例如必须绕过地址空间随机化（ASLR）或数据执行保护（DEP）；或必须先获取目标特定的秘密信息，且该操作需对每个攻击目标重复执行。",
    "AT:N": "成功攻击不依赖受影响系统的部署与运行条件，攻击者在绝大多数场景下都能触达漏洞并执行利用。",
    "AT:P": "成功攻击依赖特定的部署与运行条件，例如必须赢得竞态条件、可能需要多次尝试，或攻击者必须处于受害目标与所请求资源之间的逻辑链路上。",
    "PR:N": "攻击者在攻击前未经授权，无需任何账号或文件访问权限即可实施攻击。",
    "PR:L": "攻击者需要具备普通低权限用户的基础能力，或仅能访问非敏感资源。",
    "PR:H": "攻击者需要具备对受影响系统的显著控制权（如管理员权限），可完全访问系统配置与文件。",
    "UI:N": "除攻击者之外，无需任何用户交互即可利用该漏洞。",
    "UI:P": "成功利用需要目标用户对系统与攻击载荷进行有限的、非主动的交互，无需用户主动绕过系统内置防护。",
    "UI:A": "成功利用需要目标用户执行特定的、有意识的交互，或用户的交互行为会主动绕过防护机制从而导致漏洞被利用。",
    "VC:H": "机密性完全丧失，受影响系统内的全部信息泄露给攻击者；或仅泄露部分受限信息，但该泄露造成直接且严重的影响，例如管理员口令或服务器私钥被窃取。",
    "VC:L": "机密性部分受损，攻击者可获取部分受限信息，但无法控制所获取信息的内容与规模，且未造成直接严重影响。",
    "VC:N": "受影响系统内无机密性损失。",
    "VI:H": "完整性完全丧失或防护近乎失效，攻击者可修改受影响系统保护的任意文件；或仅能修改部分文件，但该修改造成直接且严重的后果。",
    "VI:L": "数据可能被修改，但攻击者无法控制修改后果，或修改规模有限，未造成直接严重影响。",
    "VI:N": "受影响系统内无完整性损失。",
    "VA:H": "可用性完全丧失，攻击者可完全拒绝访问受影响系统的资源，且该影响在攻击持续期间或攻击结束后依然存在；或攻击者可造成部分可用性损失，但后果直接且严重（例如阻断新连接、反复利用导致服务彻底不可用）。",
    "VA:L": "性能下降或资源可用性出现中断，但攻击者无法完全拒绝合法用户的服务，整体未造成直接严重影响。",
    "VA:N": "受影响系统内无可用性影响。",
    "SC:H": "后续系统机密性完全丧失，全部资源泄露给攻击者；或仅泄露部分受限信息，但造成直接且严重的影响。",
    "SC:L": "后续系统机密性部分受损，且未造成直接严重影响。",
    "SC:N": "后续系统内无机密性损失，或全部机密性影响被限制在受影响系统之内。",
    "SI:H": "后续系统完整性完全丧失，攻击者可修改其保护的任意文件；或修改造成直接且严重的后果。",
    "SI:L": "后续系统数据可能被修改，但后果不受攻击者控制或规模有限，未造成直接严重影响。",
    "SI:N": "后续系统内无完整性损失，或全部完整性影响被限制在受影响系统之内。",
    "SA:H": "后续系统可用性完全丧失，攻击者可完全拒绝访问其资源，且后果直接严重。",
    "SA:L": "后续系统性能下降或资源可用性出现中断，但未造成直接严重影响。",
    "SA:N": "后续系统内无可用性影响，或全部可用性影响被限制在受影响系统之内。",
    "E:X": "未使用利用成熟度指标，缺少可靠威胁情报用于判断该漏洞的利用状态。",
    "E:A": "威胁情报显示：已观测到针对该漏洞的攻击尝试或成功攻击；或已存在公开/私有可简化利用的方案（如利用工具包）。",
    "E:P": "威胁情报显示：已有公开的概念验证代码，但尚未观测到实际攻击尝试，也没有公开的简化利用方案。",
    "E:U": "威胁情报显示：无公开概念验证代码、未观测到攻击尝试、亦无公开的简化利用方案。",
    "CR:X": "信息不足，无法选择其他取值；该取值不影响环境评分。",
    "CR:H": "机密性丧失可能对组织或组织内人员造成灾难性影响。",
    "CR:M": "机密性丧失可能对组织或组织内人员造成严重影响。",
    "CR:L": "机密性丧失可能仅对组织或组织内人员造成有限影响。",
    "IR:X": "信息不足，无法选择其他取值；该取值不影响环境评分。",
    "IR:H": "完整性丧失可能对组织或组织内人员造成灾难性影响。",
    "IR:M": "完整性丧失可能对组织或组织内人员造成严重影响。",
    "IR:L": "完整性丧失可能仅对组织或组织内人员造成有限影响。",
    "AR:X": "信息不足，无法选择其他取值；该取值不影响环境评分。",
    "AR:H": "可用性丧失可能对组织或组织内人员造成灾难性影响。",
    "AR:M": "可用性丧失可能对组织或组织内人员造成严重影响。",
    "AR:L": "可用性丧失可能仅对组织或组织内人员造成有限影响。",
    "MSI:S": "该漏洞被利用后造成的完整性影响，可能导致人员严重受伤或更严重后果（对应 IEC 61508 中的“边缘”及以上类别）。",
    "MSA:S": "该漏洞被利用后造成的可用性影响，可能导致人员严重受伤或更严重后果（对应 IEC 61508 中的“边缘”及以上类别）。",
    "S:N": "漏洞后果符合 IEC 61508 中“可忽略”这一后果类别。",
    "S:P": "漏洞后果符合 IEC 61508 中“边缘”“严重”或“灾难性”后果类别。",
    "AU:N": "受某些原因限制，攻击者无法可靠地自动化杀伤链的全部四个步骤（侦察、武器化、投递、利用）。",
    "AU:Y": "攻击者可可靠地自动化杀伤链的全部四个步骤，即漏洞具备“可蠕虫化”特征。",
    "R:A": "系统在遭受攻击后可自动恢复服务。",
    "R:U": "系统在遭受攻击后需要用户手动干预才能恢复服务。",
    "R:I": "系统在遭受攻击后，用户无法恢复服务。",
    "V:D": "受影响系统所掌握的资源有限，单次利用可获取的资源相对较少，例如针对单个邮件客户端的攻击。",
    "V:C": "受影响系统资源丰富，通常由系统运营方而非终端用户直接负责，例如针对中心邮件服务器的攻击。",
    "RE:L": "响应漏洞所需工作量很小，例如完善文档说明、配置规避，或厂商给出的无需立即升级的指引（如防火墙过滤规则配置）。",
    "RE:M": "响应漏洞需要一定工作量，且实施时可能造成轻微服务影响，例如简单的远程更新、禁用子系统、驱动级的低干预升级。",
    "RE:H": "响应漏洞的工作量显著或困难，可能造成长时间的、需排期的服务影响；或无法远程响应，只能通过物理更换解决（例如返厂维修、微码或 UEFI BIOS 升级）。",
    "U:X": "未使用该指标，供应商未给出紧急度评估。",
    "U:Clear": "供应商评估该漏洞影响无紧急度（信息性）。",
    "U:Green": "供应商评估该漏洞影响的紧急度较低。",
    "U:Amber": "供应商评估该漏洞影响具有中等紧急度。",
    "U:Red": "供应商评估该漏洞影响具有最高紧急度。",
  },
  en: {},
};

// ---------------------------------------------------------------------------
// 辅助函数 Helpers
// ---------------------------------------------------------------------------

// 去掉文案末尾的短码，例如 "Attack Vector (AV)" -> "Attack Vector"
function cvssStripCode(text) {
  return String(text || "").replace(/\s*\([^)]*\)\s*$/, "");
}

function cvssUiText(lang, key) {
  const pack = CVSS_UI[lang] || CVSS_UI.en;
  if (pack[key] !== undefined) return pack[key];
  return CVSS_UI.en[key] !== undefined ? CVSS_UI.en[key] : key;
}

function cvssTypeLabel(lang, key) {
  const dict = CVSS_TYPE_LABELS[lang];
  if (dict && dict[key]) return dict[key];
  return { title: key, desc: "" };
}

function cvssGroupLabel(lang, key) {
  const dict = CVSS_GROUP_LABELS[lang];
  if (dict && dict[key]) return dict[key];
  return key;
}

function cvssMetricName(lang, short, fullName) {
  const dict = CVSS_METRIC_NAMES[lang];
  if (dict && dict[short]) return dict[short];
  return cvssStripCode(fullName);
}

function cvssOptionName(lang, short, value, fullName) {
  const dict = CVSS_OPTION_NAMES[lang];
  const translated = dict ? dict[short + ":" + value] : undefined;
  if (translated) return translated;
  return cvssStripCode(fullName) || value;
}

function cvssMetricTip(lang, short, original) {
  const dict = CVSS_METRIC_TIPS[lang];
  if (dict && dict[short]) return dict[short];
  return original || "";
}

function cvssOptionTip(lang, short, value, original) {
  const dict = CVSS_OPTION_TIPS[lang];
  if (dict && dict[short + ":" + value]) return dict[short + ":" + value];
  if (lang !== "en" && short.charAt(0) === "M") {
    return cvssUiText(lang, "defaultSameAsBase");
  }
  return original || "";
}

function cvssMacroLabel(lang, key) {
  const dict = CVSS_MACRO_LABELS[lang];
  if (dict && dict[key]) return dict[key];
  return key;
}

function cvssMacroValue(lang, key) {
  const dict = CVSS_MACRO_VALUES[lang];
  if (dict && dict[key]) return dict[key];
  return key;
}

function cvssSeverityLabel(lang, qualScore) {
  const map = {
    None: "severityNone",
    Low: "severityLow",
    Medium: "severityMedium",
    High: "severityHigh",
    Critical: "severityCritical",
  };
  const key = map[qualScore];
  return key ? cvssUiText(lang, key) : qualScore;
}

// ---------------------------------------------------------------------------
// 处置建议 / Remediation advice
// ---------------------------------------------------------------------------
const CVSS_ADVICE = {
  zh: {
    Critical: [
      "立即启动应急响应，建议 72 小时内完成补丁、升级或隔离处置。",
      "对暴露在互联网的资产优先收敛访问入口，启用强身份鉴别与最小权限。",
      "开启针对该漏洞的检测规则与日志告警，持续跟踪异常访问与利用尝试。",
    ],
    High: [
      "纳入本期高优先级修复计划，建议 7 日内完成补丁或升级。",
      "修复前采取缓解措施：限制访问来源、收敛暴露面、启用强身份鉴别与最小权限。",
      "补充针对该漏洞的监测规则，关注异常访问与利用尝试。",
    ],
    Medium: [
      "纳入常规修复计划，建议 30 日内完成修复。",
      "修复前评估暴露面，必要时限制访问来源或临时关闭受影响功能。",
      "关注厂商公告与威胁情报，出现在野利用时按高优先级处理。",
    ],
    Low: [
      "结合版本迭代安排修复，建议 90 日内完成。",
      "保持现有防护策略，按需收敛非必要服务与接口。",
      "纳入常规漏洞监测与复查范围。",
    ],
    None: [
      "当前评分未体现可被利用的影响，可按常规流程跟踪版本更新。",
      "保留评估记录，待威胁情报或资产暴露面变化时重新评估。",
    ],
  },
  en: {
    Critical: [
      "Start incident response immediately; patch, upgrade or isolate within 72 hours.",
      "Reduce internet exposure first, enforce strong authentication and least privilege.",
      "Enable detection rules and alerting for this vulnerability; track exploitation attempts.",
    ],
    High: [
      "Schedule in the current high-priority remediation cycle; patch or upgrade within 7 days.",
      "Until patched: restrict access sources, reduce exposure, enforce strong authentication and least privilege.",
      "Add monitoring rules for this vulnerability and watch for unusual access or exploitation attempts.",
    ],
    Medium: [
      "Schedule in the regular remediation cycle; remediate within 30 days.",
      "Assess exposure before patching; restrict access or disable affected features if needed.",
      "Track vendor advisories and threat intelligence; escalate if exploitation is observed in the wild.",
    ],
    Low: [
      "Fix alongside normal release cycles; remediate within 90 days.",
      "Keep current protections and retire unnecessary services and interfaces where practical.",
      "Keep the record in routine vulnerability monitoring and re-assessment.",
    ],
    None: [
      "No exploitable impact is reflected in the score; track vendor updates as usual.",
      "Keep the record and re-assess if threat intelligence or asset exposure changes.",
    ],
  },
};

function cvssAdviceList(lang, qualScore) {
  const pack = CVSS_ADVICE[lang] || CVSS_ADVICE.en;
  return pack[qualScore] || pack.None;
}
