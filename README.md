# Cadra

Cadra 是 Arkret 可选的独立服务端媒体执行服务。首项是经过明确授权的通话音频录制：捕获授权范围内的音轨，逐段加密并提交到正式 Arkret Blob，由指定生产者原签发布结果。普通通话与附件不依赖 Cadra。

Cadra 不充当一般 SFU、附件存储或治理站。单段产物密钥不是通话帧解密密钥。服务签名身份与 Coland 及普通 SFU 隔离；生产能力在完整授权与真实链路验收前不得启用。

## 当前实现

`RecordingSpool` 复用 SDK 的 STREAM 录制编码器，限制单次输出大小并冻结同次重试所用的密文字节和描述符。`CaptureDelivery` 使用独立服务密钥对完整上传请求签名。调用方须提供独立解析的治理站投影、服务描述和有效授权。可调用 upload 发送签名 HTTPS 请求并核对 Blob 响应。上传成功后可在调用方复核当前权限并持有授权锁时签出录制 Ready 原件。寄宿转发和治理接纳分别由获准的寄宿站和治理站负责。组件测试可运行 `cargo test --locked`，验证冻结重试、内容承诺和签名边界，不代表真实媒体或服务验收。

规范：[Arkret v1](https://github.com/arkret-org/arkret/tree/main/spec/v1)。工程归口：[2215](https://github.com/arkret-org/cowork/blob/main/tasks/impl-done/2026-12-13-2215-protocol-downstream-calls-and-media.md)。

## 容器发布

本机构建镜像时用 `docker buildx build --build-context sdk=../arkret-rust-sdk .` 提供相邻的 SDK 源码。CI 在两个架构上使用 Rust 测试检出的同一 SDK 提交。

GitHub Actions 的 Docker Images 在 PR 上构建并检查 Linux amd64 和 arm64 镜像。合入 main 后发布到 `ghcr.io/arkret-org/cadra`，标签为 `edge`、`main`、`sha-<短提交号>`。发布 GitHub Release 后生成版本标签，最新稳定版维护 `latest`。手动运行可填写已发布的 `release_tag`。配置 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN` 后，Release 同步到 Docker Hub。首次发布后检查 GHCR 包对消费方的读取权限，正式部署使用清单摘要。

镜像以 UID/GID 10002 运行单任务监督进程，不监听端口。控制端须提供私有 stdin/stdout、专用的 0700 可写 `CADRA_JOB` 目录、独立挂载且同一服务身份跨作业共享的 0700 持久目录 `CADRA_DEDUP_DIR`、只读凭据目录 `CREDENTIALS_DIRECTORY` 下独占的 `cadra.seed` 和下文的站点参数。根文件系统可以只读。采集脚本位于 `/opt/cadra/livekit_audio.py`，由可信控制端另行隔离运行，不挂载签名凭据。没有任务配置时容器拒绝启动。不要把它配置成随站点常驻或自动重启的服务。

## 单段受控进程

录制默认关闭。下文的可信监督进程由外部控制端提供。部署脚本 deploy/supervisor.py 仅管理任务锁、凭据、摘要持久化与进程管道，不核验授权原件，也不启动采集器。仅在可信监督进程能核验原件、保持当前授权并隔离管道时运行。监督进程将当前 Start、原服务、授权截点和限定音轨租约通过私有管道交给 `recorder/livekit_audio.py`（Linux x86_64、CPython 3.12、LiveKit RTC）。它关闭自动订阅，只选指定发布者和音轨。加入前、每次接收和交付前都要收到同序号许可。断管、换代、失权或过期即丢弃缓存。每段最多采样 30 秒。只订阅 JWT 最长 45 秒，服务端校验签名。入会前剩余时间必须覆盖请求采样时长加 8 秒，包含断连和原生清理预算。采样、授权和密钥截止独立检查，不以 JWT 延长任何一项。不得把 SFU 签发密钥交给录制进程。清理完成后再申请一次放行。采集脚本就绪时输出 `ARMED 45`，控制端在发放租约前核对本地上限与签发端一致。采集脚本输出 `PCM_BYTES=<十进制字节数>\n` 后分块写入 48 kHz 单声道 s16le。控制端必须按请求采样数的两倍精确读满，核对 EOF、成功退出及仍有效的授权，任何失败都丢弃整段。公网 WSS 仅允许根路径，全量核对解析结果并固定第一个公网 IP。所有 WSS 目标（包括直接配置的 IPv4 和 IPv6）均由采集进程在回环地址开设单次 WebSocket 连接，原生客户端使用随机一次性票据。采集器通过已固定的地址建立 TLS，按原始主机名或 IP 校验证书的 SAN，域名连接使用原域名作为 SNI，并在加密连接内替换订阅凭据。拒绝重定向，不回退到域名重解析。直接配置 IP 时证书必须覆盖该 IP。外部下发的明文 WS 地址只允许本机测试的 `ws://127.0.0.1`。部署另须限制原生 RTC 的 ICE、TURN 和其他网络出口。控制端须在私有管道内转码为 Ogg，禁止将明文写入磁盘。

`cargo build --locked --bin cadra` 生成单次执行的封存和签名进程。部署提供HTTPS 治理站地址 `CADRA_STATION`、带片段的完整签名方法 `CADRA_SIGNING_METHOD`、`CADRA_DESTINATION`、同一受信域 `CADRA_DOMAIN`、`CADRA_FOCUS` 和专用私有绝对目录 `CADRA_OUTBOX`。该目录所在文件系统须支持硬链接。公网部署通过 `CADRA_VERIFIED_ROUTE` 指定受信监督进程原子发布的本机只读文件绝对路径，内容为 JSON 数组 `[VerifiedServiceRoute, ServiceDescribe]`。监督进程负责验证和刷新，禁止直接采用网络输入。每次上传和重试复核有效期、目标、能力与出口限制。仅限同机回环部署可单独指定 `CADRA_TRUST_ROOT` 固定专用 CA。进程先同步临时文件，再以硬链接发布。已有同名文件仅在内容一致时可复用，内容冲突时停止交付。只接受已核验的同段连续 Start 和 Stop。启动后监督进程须先登记当次公钥，再通过私有管道交付已授权 Ogg、精确段密钥及必要的提交和复核结果。监督进程负责每次交付、重试和签署前的授权复核。监督进程须提供房间、发布者和实际轨道 ID。`CADRA_CAPTURE_MAX_MS` 最长 30 秒，`CADRA_CAPTURE_MAX_BYTES` 默认 1 MiB、上限 16 MiB，均不延长签发的租约。恢复时沿用原资源限制。未实现跨段或断线续录。

监督进程保存签署后回传的摘要。用同一私有目录，执行 `cadra <intent 摘要> [Ready 摘要]` 可取回原 Ready。保留冻结意图和原签事件，不保存段密钥、签名密钥或明文。恢复不签发新事件，不授予转发和回放权。监督进程应在取得最终提交并完成审计后清理私有目录。每次新签发或签前恢复都要求独立 Cadra 监督进程设置 `CADRA_KEY_PIPE=1` 并在专用 stdin 最前注入该服务的 32 字节签名种子。按任务独占私有目录，在上传前同步写入密文、描述符、原件与路由绑定。监督进程应持久记录 `CADRA_INTENT` 摘要，串行执行同一任务。设置 `CADRA_JOB` 时，工作进程在报告摘要前原子发布该目录中的 intent 记录，监督进程独立核对。若在收到回执后、批准签名前崩溃，用相同身份和 `CADRA_RESUME_INTENT` 摘要启动，重新核对当前权限后在 WAITING 输入 Stop 提交号的 JSON 字符串，恢复同一上传并重新验证回执。若已签出，唯一提交点是 `outbox/{intent}.ready`，前 64 字节是意图摘要文本与原件字节拼接后的 SHA-256 小写十六进制摘要，其后为原件。恢复时核对冻结意图、签名公钥、签名、结果修订与产物。孤立的旧索引、未知文件或冲突条目须隔离审计。不得把种子放入环境、命令行或任务目录。部署缺少可信监督、媒体发证及授权交付时不得启动。

若签名后在发布前中断，保留唯一的 `{intent}.ready.{随机整数}.pending`。监督器在任务锁内识别记录，不向恢复进程提供凭据。工作进程核对意图、密文、原始绑定、验证方法和已签字节后，才能以硬链接完成发布。已有正式文件时两者必须完全相同。不可判断是否签署完毕的空文件或残缺记录必须保留现场。孤立旧索引、多个暂存、账本冲突或验签失败时，任务原位隔离，重复启动仍拒绝处理。监督器只输出固定原因码。先停止任务并备份整个私有目录，离线核验原始意图和签署记录，不得仅删除异常文件后重签。

在本仓执行 `python -B tests/host/recovery.py` 会用独立子进程中断签前、签署暂存后及正式发布后的写入，并用打包监督器和工作进程复核过期拒绝、无凭据恢复与孤立记录隔离。Linux 的 [恢复工作流](.github/workflows/recovery.yml) 另加 `--guest`，仅对新建的无网卡 QEMU 客体和临时 ext4 盘切断虚拟电源。使用测试向量生成密文和临时签名，不接触生产任务、物理电源或公网服务。实站授权及回放另由 Cotest 联验。

`tests/host` 目录下的 local_unit.py、local_vm.py、guest_init.py 和 windows_boot.py 仅供本地隔离测试，不用于生产部署。虚机使用 `/boot/vmlinuz-$(uname -r)`，使用自定义内核的测试宿主可将 `/etc/cotest/cadra-kernel` 链接到受信任的内核镜像。

## 独立部署与恢复

在 Cadra 仓库执行 `cargo build --locked --release --bin cadra`。从同一工作区的 `cargo metadata --no-deps --format-version 1` 读取 `target_directory`，将其中的 release 可执行文件作为 `python -I -B deploy/install.py --worker <可执行文件> --destination <新的绝对目录>` 的输入。核对输出摘要，将程序目录设为服务账户只读。运行端需要 Python 3.11 或更高版本。实时录制组件另在安装 LiveKit RTC 的 Linux 执行环境运行，只接受指定轨的短租约和逐帧许可。

为独立 Cadra 身份建立受服务账户独占的凭据目录、每个任务单独的可写 `CADRA_JOB` 绝对目录和私有控制管道。任务目录由监督进程独占，必须在本地支持硬链接和文件锁。不要复用已结束的任务目录。另为同一服务身份配置唯一、持久、私有且与作业目录互不包含的 `CADRA_DEDUP_DIR` 绝对目录。首次采集缺失此目录将拒绝。相同交接允许幂等重试，冲突绑定或段密钥拒绝。不能按作业结束或本机文件时间清空去重承诺。使用前述站点、信任根、域、焦点和服务 DID 配置。让通信进程仅使用本机 HTTPS 治理端点。程序无需站端数据库、签发密钥或用户凭据。

- Windows 在服务账户下设置 `CADRA_PROTECTED_KEY` 为任务目录之外新文件的绝对路径，首次执行 `python -I -B supervisor.py --provision`。DPAPI 将服务种子绑定到当前 Windows 身份。重复初始化拒绝覆盖。凭据和任务目录都应限制 ACL。更换身份前先处理旧任务。
- Linux 使用专用低权限账户及 systemd 加密凭据 `LoadCredentialEncrypted=cadra.seed`，解密后的凭据须为仅该账户可读的 32 字节随机种子。监督进程读取系统提供的 `CREDENTIALS_DIRECTORY`。若凭据由 root 持有，文件系统须提供 system.posix_acl_access，ACL 必须仅允许属主和任务 UID 读取。该分支需要在目标系统另验。
- 控制端以 `python -I -B supervisor.py` 启动独立进程，按前述单段协议提供原件、媒体和每次批准。监督进程仅通过子进程专用匿名管道传入种子。密钥在运行期进入受信进程内存。部署时关闭核心转储，隔离同账户的其他进程。
- 监督进程持有任务排他锁。只有冻结摘要已同步发布且完成独占声明后才允许发出上传。重启沿用同一任务目录和身份，监督进程自行定位摘要。控制端仍需重新确认公钥、当前 Stop、截止时间以及授权。已签任务可无密钥恢复原件。缺失、损坏或不一致的记录应停止任务并交由审计，不回退到重新采集。未形成完整摘要的中断不保证恢复。

Windows 安装包包含离线转写辅助工具 `windows_transcribe.ps1`，可用 `-Language en-US` 指定已安装的识别语言，默认使用当前界面语言。无可识别语音以退出码 2 结束且不输出转写，控制端不得提交空文本。安装器不注册开机服务，不自动开放端口。接入方必须提供可信的控制进程及当前权限源。

## LiveKit recorder runtime

The pinned recorder environment is Linux x86_64 or arm64 with CPython 3.12. Deploy the staged recorder and `requirements-linux.txt` together. Install into a dedicated recorder environment using the exact wheels and hashes:

```sh
python3.12 -m venv recorder-venv
recorder-venv/bin/python -I -m pip --isolated install --require-hashes --only-binary=:all: --index-url https://pypi.org/simple -r requirements-linux.txt
recorder-venv/bin/python -I -m pip --isolated check
```

Run the recorder with that interpreter. The pinned LiveKit version supports the native shutdown hook required before exporting audio. Changes to the lock require testing that cleanup behavior with the selected runtime, not just downloading the new wheels.

## 采集与密文内存边界

控制端在 `CADRA_WAITING` 后写入两行 JSON，第一行是具名对象 `{start, policy, mls_state, sender_public_key_multibase, delivery_deadline, media_deadline, duration_ms, selection}`，第二行是签名的段密钥交接。selection 依次为房间、发布者、轨道 ID。delivery_deadline 从原 Start 提交起算，最多 30 秒且受授权约束。media_deadline 来自实际媒体许可。仅在 `CADRA_ADMITTED` 后才可开始采集。收到许可不代替逐帧审批。采集并转码后先发十进制媒体字节数和换行，再发精确长度的二进制内容。中断发送 `abort` 或关闭管道。收到 `CADRA_SEALED` 后交付原 Stop。

注册、交接等待、等待 Stop 和签后确认各限 15 秒，实际采集限请求时长加 15 秒且受媒体许可约束。上传与签名前复核不越过原 Stop 后 120 秒及产物保留期限，重试不刷新期限。每次上传最多 30 秒，为收尾保留 5 秒。监督进程通过独立计时器回收整个作业进程树。

采集进程只继承输入管道和受限的生产者、焦点、资源配置，拿不到签名种子、上传路由或签名进程的输出句柄。它是受信任的同机组件，部署仍要用操作系统账户和访问控制保护服务目录。密钥或轨道授权撤销时控制端立即切断输入。租约到期时阻塞中的采集进程也会终止。

每个作业绑定一个 Start、一个 Stop 和一个产物。录音和转写按顺序写入 SDK 的 STREAM 编码器，使用 64 KiB 输入缓冲。只把密文写入私有匿名临时文件。按每个满额并发作业预留 64 MiB 私有空间作为运维余量，另计未清理作业与去重账本。上传复用只读密文映射，单独发送 multipart 首尾。SDK 对完整字节切片进行摘要校验，映射页由操作系统管理。签前恢复会逐块复制到独占临时文件并核对摘要，不直接映射可变的作业文件。签后重放只按 64 KiB 分块核对原冻结意图和完整密文摘要，验证 Ready 绑定和签名，不再分配第二份密文文件。每次上传从同一不可变产物开始，不跨授权拼接轨道或重用密钥。

## 去重账本升级和维护

每个服务身份使用本机独占目录。停止所有旧进程，备份原目录，统一升级全部工作进程后再恢复接单。禁止混跑或降级，旧版看不到新账本。新版在 `CADRA_DEDUP_DIR/handoffs.sqlite3` 中保存四元组摘要和交接承诺，不保存原始密钥。逐次交接仍核对相应的旧 `.dedup` 文件。默认主库上限为 1 GiB，可在监督进程设置 `CADRA_DEDUP_MAX_BYTES` 调整，另为事务日志和备份预留空间。容量不足、锁超时或校验失败时拒绝新交接。备份、恢复和迁移均需覆盖整个目录。

离线维护时，设置相同的 `CADRA_DEDUP_DIR` 及容量限制，以服务账户运行 `cadra --compact-dedup`。每个旧文件先持久化同一承诺，复读一致才移除。中断可重跑。冲突、符号链接或残缺记录会使迁移停止，须保留原件核查。退出成功时输出迁移条数。没有可独立验证的全局终态证明时保留冲突索引，禁止按文件时间删除。

## 本地基准

- 在 Cadra 执行 `python -B tests/benchmark.py --repeat 3 --jobs 4`。每轮按 1 MiB 与 16 MiB、单作业与并发作业分别启动独立进程。输出 JSON Lines，记录封存与摘要耗时、进程峰值常驻内存和同时持有的密文文件逻辑字节数。使用项目 dev 构建，结果不代表生产容量。
- 在邻接的 Cotest 仓库使用 Linux 媒体运行环境执行 `python3 -I -B scripts/benchmark-cadra-media.py --server <LiveKit 可执行文件> --packages <固定版本的 Python 包目录>`。仅使用本机临时凭据。检查短段、满 30 秒、许可停滞和断轨。帧间隔为控制端观察到的请求间隔，包含调度时间。每次完整采集必须收到连续的样本计数和精确的音频长度。五帧待许可队列溢出或单帧尺寸异常时丢弃整段。此检查不证明上游网络未丢包，也不覆盖治理站接纳。
