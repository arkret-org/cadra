# Cadra

Cadra 是 Arkret 可选的独立服务端媒体执行服务。首项是经过明确授权的通话音频录制：捕获授权范围内的音轨，逐段加密并提交到正式 Arkret Blob，由指定生产者原签发布结果。普通通话与附件不依赖 Cadra。

Cadra 不充当一般 SFU、附件存储或治理站。单段产物密钥不是通话帧解密密钥。服务签名身份与 Coland 及普通 SFU 隔离；生产能力在完整授权与真实链路验收前不得启用。

## 当前实现

`RecordingSpool` 复用 SDK 的 STREAM 录制编码器，限制单次输出大小并冻结同次重试所用的密文字节和描述符。`CaptureDelivery` 使用独立服务密钥对完整上传请求签名。调用方须提供独立解析的治理站投影、服务描述和有效授权。可调用 upload 发送签名 HTTPS 请求并核对 Blob 响应。上传成功后可在调用方复核当前权限并持有授权锁时签出录制 Ready 原件。当前代码不启动录制，也不代寄宿站转发或判定结果已接纳。组件测试可运行 `cargo test --locked`，验证冻结重试、内容承诺和签名边界，不代表真实媒体或服务验收。

规范：[Arkret v1](https://github.com/arkret-org/arkret/tree/main/spec/v1)。工程归口：[2215](https://github.com/arkret-org/cowork/blob/main/tasks/impl-active/2026-12-13-2215-protocol-downstream-calls-and-media.md)。
