<div align="center">

# `regexrail`

**暗色毛玻璃矢量 SVG 正则铁路图渲染器、Thompson-NFA 灾难性回溯（ReDoS）复杂度静态分析器、安全反例合成器、交互式浏览器工坊与 `stdio` MCP 服务器 —— 零运行时依赖。**

[![CI](https://github.com/chuanfeng-he/regexrail/actions/workflows/ci.yml/badge.svg)](https://github.com/chuanfeng-he/regexrail/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-38bdf8.svg)](https://github.com/chuanfeng-he/regexrail)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-34d399.svg)](https://github.com/chuanfeng-he/regexrail)
[![License: MIT](https://img.shields.io/badge/license-MIT-a78bfa.svg)](LICENSE)
![ReDoS Safe Badge](assets/badge.svg)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-chuanfeng-he-regexrail-955a7ead/badge.svg)](https://www.tensorblock.co/mcp/servers/github-chuanfeng-he-regexrail-955a7ead)

[English](README.md) · [简体中文](README.zh-CN.md)

<img src="assets/demo.svg" alt="RegexRail 矢量铁路图与 Thompson-NFA ReDoS 复杂度分析演示" width="100%"/>

</div>

---

## 核心特性

1. **零私有依赖的纯 Python 递归下降正则 AST 解析器 (`regex_ast.py`)**：完全不依赖在 Python 3.11–3.14 中逐步废弃的 `sre_parse` / `re._parser`，原生支持分支、贪婪/懒惰/占有量词（`*+`, `++`）、命名分组、原子组 `(?>...)`、内联标志、零宽断言、字符类、反向引用，并生成逐步自然语言 AST 解析 (`explain_regex`)。
2. **暗色毛玻璃矢量 SVG 铁路图渲染器 (`railroad_svg.py`)**：自底向上精确计算边界框 `(width, height, baseline_y)`，支持平滑三次贝塞尔 S 曲线分支、量词跳过与回环轨道、分组边框与 `○──` / `──◎` 终端节点，内置 `cyber`、`amber`、`blueprint` 三套主题，可直接嵌入 GitHub `README.md` 与 PR 评论。
3. **永不卡死的 Thompson-NFA ReDoS 静态分析与安全反例合成 (`redos_nfa.py`)**：
   - 静态识别 $O(2^n)$ 嵌套量词（Star-Height $\ge 2$，如 `(a+)+$`、`(\w+\s?)+$`）、$O(2^n)$ 重叠分支循环（如 `(\w|\d)+$`）、$O(n^2)/O(n^3)$ 相邻重叠无界通配符（如 `\s*.*\s*$`、`\d+.*\d+X`）与反向引用风险。
   - 构造有界 `(prefix, pump_unit, fail_suffix)` 见证字符串，仅在安全微小长度 `n = 4, 8, 12, 16`（步数硬上限保护，耗时 `<15 ms`）下实测回溯增长率，并给出**等价折叠或原子组 `(?>...)` 安全改写建议**。
4. **全仓库代码扫描 (`regexrail scan`)**：基于 Python `ast` 提取 `re.compile` / `re.search` 等调用，并扫描 JS/TS 文件中的 `/pattern/flags` 与 `new RegExp(...)` 字面量。
5. **交互式浏览器工坊 (`regexrail studio`) 与内置 `stdio` MCP 服务器 (`regexrail mcp`)**：本地 `127.0.0.1` 实时预览铁路图、ReDoS 雷达与捕获组高亮，同时支持 `--export-html` 导出单文件离线版，或接入 Claude Code / Cursor 让 AI Agent 在提交代码前自动校验正则安全性。

---

## 快速上手

```bash
pip install regexrail

# 1. 渲染暗色毛玻璃 SVG 铁路图并执行 ReDoS 复杂度分析
regexrail inspect '^https?://(?P<host>[a-z0-9.-]+)/(?P<id>tok_[a-f0-9]{8,32})$' \
  --svg railroad.svg \
  --theme cyber

# 2. 扫描整个代码库中的高危 ReDoS 正则字面量
regexrail scan src/ --fail-on high

# 3. 启动本地交互式浏览器工坊（或导出离线单文件 HTML）
regexrail studio --demo
regexrail studio --demo --export-html playground.html
```

---

## MCP 服务器配置

支持 NDJSON 与 `Content-Length` 双帧协议：

```json
{
  "mcpServers": {
    "regexrail": {
      "command": "regexrail",
      "args": ["mcp"]
    }
  }
}
```

提供工具：`regex_analyze_safety`、`regex_render_railroad_svg`、`regex_scan_codebase`。

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
