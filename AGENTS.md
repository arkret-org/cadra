# Cadra 项目规则

先读同工作区 `../cowork/AGENTS.md` 和唯一实施 owner `../cowork/tasks/impl-active/2026-12-13-2215-protocol-downstream-calls-and-media.md`。协议只有 `../arkret/spec/v1/` 一个真相源。使用 SDK 类型及 STREAM 编码，不复制 wire、导出标签或密码学实现。

Cadra 是可选的独立媒体执行服务，使用独立签名身份、凭据和部署。不读取 Coland／Coauth 数据库、配置或私钥，不依赖它们的实现 crate，不替用户或治理站签名。普通 SFU 转发和 Blob 存储不归 Cadra。单段 DEK 不授予采集或解码。

先完成限定音轨真实录制：有效 Start 和当前授权、实际 writer 撤权／换钥边界、无明文落盘、真实密文 Blob 回执、原生产者 Ready 和授权回放。上述能力缺任一项默认关闭。跨服务身份明文转授不得以部署配置代替规范裁决。仓库内过程产物只放被忽略的 `artifacts/`。
