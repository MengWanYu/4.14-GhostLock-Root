# 文档索引 / Documentation index

## 中文

| 文档 | 内容 | 何时读 |
|---|---|---|
| [`GUIDE-4.14-ADAPT.md`](GUIDE-4.14-ADAPT.md) | 主文档：原语链全图、静态侦察配方、必改项与可复用项、窗口几何重推、构建与 bring-up 序列 | 首次移植前，通读 |
| [`PITFALLS.md`](PITFALLS.md) | 失败模式目录：症状 → 成因 → 修法 | 每次上机前 |
| [`ERRATA-QUICK.md`](ERRATA-QUICK.md) | 崩溃取证与运行纪律速查卡 | 上机时放在手边 |
| [`AGENT-PLAYBOOK.md`](AGENT-PLAYBOOK.md) | 把适配工作交给 agent 的操作规则、已验证结论表、prompt 模板 | 准备委派之前 |
| [`DEVICE-Y7S.md`](DEVICE-Y7S.md) | 参考机型（vivo Y7s）的平台参数、分区布局、固件指纹 | 对照自己的设备 |
| [`../README.md`](../README.md) | 仓库总览、能力矩阵、流水线概览 | 第一次进入仓库 |
| [`../SAFETY.md`](../SAFETY.md) | 安全规范 | 第一次上机前 |

### 建议的阅读路径

```
README.md
  → SAFETY.md
  → PITFALLS.md
  → GUIDE-4.14-ADAPT.md
  → DEVICE-Y7S.md（对照自己的设备参数）
  → AGENT-PLAYBOOK.md（决定是否委派）
```

`ERRATA-QUICK.md` 不按顺序读，崩溃或异常时查阅。

## English

| Document | Contents | When |
|---|---|---|
| [`GUIDE-4.14-ADAPT.md`](GUIDE-4.14-ADAPT.md) | Main guide: primitive chain, static reconnaissance recipes, required vs reusable changes, window geometry recomputation, build and bring-up sequence | Before a first port |
| [`PITFALLS.md`](PITFALLS.md) | Failure catalogue: symptom → cause → fix | Before every device session |
| [`ERRATA-QUICK.md`](ERRATA-QUICK.md) | Crash forensics and operating discipline, condensed | Keep open during a session |
| [`AGENT-PLAYBOOK.md`](AGENT-PLAYBOOK.md) | Operating rules, verified findings and prompt template for delegating to an agent | Before delegating |
| [`DEVICE-Y7S.md`](DEVICE-Y7S.md) | Reference target parameters, partition layout and firmware fingerprints | While mapping your own device |
| [`../README.md`](../README.md) | Repository overview, capability matrix, pipeline summary | Entry point |
| [`../SAFETY.md`](../SAFETY.md) | Safety rules | Before the first session |
