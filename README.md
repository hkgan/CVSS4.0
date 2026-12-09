# CVSS v4.0 calculator

Deployed: https://redhatproductsecurity.github.io/cvss-v4-calculator/

## 界面说明 / UI notes

- 中英文切换：右上角「中文 / EN」按钮，选择结果保存在浏览器 localStorage（键名 `cvss4-calculator-lang`）。
- 文案资源集中在 `i18n.js`，只包含展示文案（指标名、取值名、说明），不参与任何评分计算；新增语言只需在该文件中补充一份字典。
- 依赖已本地化到 `vendor/vue.global.prod.js`，离线可用；该文件缺失时会自动回退到 unpkg CDN。
- 直接双击 `index.html` 即可使用；如需通过 HTTP 访问，可在目录下执行 `python -m http.server 8000`。

### 评分卡 / Score card

- 左侧显示最终分与等级、严重度刻度尺、向量字符串（点击复制）。
- 三个口径分数：基础分（仅 Base）、威胁分（Base + Threat）、环境分（Base + Environmental）。
- 数值构成（Nomenclature）按实际填写的指标自动判定：`CVSS-B` / `CVSS-BT` / `CVSS-BE` / `CVSS-BTE`。
- 下方色块图例给出各等级的分数区间：无 0.0、低 0.1–3.9、中 4.0–6.9、高 7.0–8.9、严重 9.0–10.0。

### 评估报告 / Assessment report

点「生成评估报告」打开弹窗：左侧填写漏洞名称、编号/CVE、评估日期、受影响资产、评估人/单位、描述、已采取措施；右侧实时生成报告预览（标题、分数、三个口径分数、宏向量、向量、处置建议、说明）。

- 处置建议留空时按等级自动生成（严重/高/中/低各一套），填写后以填写内容为准。
- 底部操作：复制 Markdown、下载 JSON、保存记录（localStorage，键名 `cvss4-calculator-records`，最多 50 条）、打印 / 导出 PDF（打印样式只输出报告正文）。

### 计算过程 / Calculation trace

点「查看计算过程」打开弹窗，展示 EQ1–EQ5（EQ3+EQ6 合并）的取值、宏向量基准分、下一级基准分、最大评分差、深度、严重度距离、比例与扣减，表格数据由 `cvss_trace.js` 计算。

## 文件职责 / Files

| 文件 | 说明 |
| --- | --- |
| `index.html` | 页面结构（Vue 模板，含报告与计算过程弹窗） |
| `styles.css` | 全部样式、响应式与打印样式 |
| `app.js` | Vue 应用：语言状态、交互、三口径分数、报告导出 |
| `i18n.js` | 中英文文案（含处置建议）与展示辅助函数 |
| `cvss_config.js` | 指标定义（名称、取值、说明、默认值） |
| `cvss_trace.js` | 评分过程追踪：与 `cvss_score.js` 同算法，额外返回各 EQ 中间量 |
| `cvss_score.js` / `cvss_lookup.js` / `max_composed.js` / `max_severity.js` | 官方评分算法与查表数据，**不建议改动** |
| `metrics.js` / `cvss_details.js` | 向量顺序校验与宏观向量维度 |

评分结果与 FIRST 官方计算器一致，例如 `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` = **9.3 Critical**。
`cvss_trace.js` 的最终分在 4000 组随机向量上与 `cvss_score.js` 逐一比对，结果完全一致。
![Uploading image.png…]()
![Uploading image.png…]()
![Uploading image.png…]()
![Uploading image.png…]()



