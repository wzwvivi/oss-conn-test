# oss-conn-test

阿里云 OSS 连通性测试脚本 —— 在新服务器上部署 TSN 日志分析平台之前，
先验证这台机器能不能正常使用 OSS（网络 / 凭据 / 权限 / 时钟 / 带宽）。

## 快速开始

```bash
pip install oss2

# 方式一：直接读平台的 .env（推荐，不用手抄配置）
python oss_conn_test.py --env-file /path/to/backend/.env

# 方式二：环境变量（与平台同名）
export OSS_ACCESS_KEY_ID=xxx
export OSS_ACCESS_KEY_SECRET=xxx
export OSS_BUCKET=xxx
export OSS_ENDPOINT=https://oss-cn-beijing.aliyuncs.com
python oss_conn_test.py

# 完整读写链路（上传 1MB 探针 → HEAD → 预签名下载 → 删除，全自动清理）
python oss_conn_test.py --env-file /path/to/backend/.env --write

# 粗测带宽（探针加大到 32MB）
python oss_conn_test.py --env-file /path/to/backend/.env --write --size-mb 32
```

退出码：`0` 全部通过 / `1` 有失败项 / `2` 配置缺失。

## 会不会影响现有 OSS 数据？

**不会。**

| 模式 | 行为 |
|---|---|
| 默认（只读） | 只做 DNS / TCP / 鉴权 / GetBucketInfo / 前缀列举，不写任何字节 |
| `--write` | 只在隔离前缀 `__conn_test__/` 下写一个探针文件，测完自动删除 |

脚本在任何情况下都 **不会读写删平台生产前缀 `shared_tsn/` 下的对象**
（只读列举时只显示 key 和大小，不下载内容）。

## 检查项与常见失败对照

| 检查项 | 失败时的含义 |
|---|---|
| DNS 解析 | 服务器 DNS 配置有问题，或无法出公网 |
| TCP 443 | 防火墙/安全组挡了出方向 443，或需要代理 |
| endpoint 类型 | `-internal` 内网 endpoint 只有同地域阿里云 ECS 能用；私有机房必须换公网 endpoint |
| `InvalidAccessKeyId` | AccessKeyId 配错或已禁用 |
| `SignatureDoesNotMatch` | AccessKeySecret 配错 |
| `AccessDenied` | 凭据有效但 RAM 子账号权限不足 |
| `NoSuchBucket` | bucket 名字错，或 endpoint 地域与 bucket 不匹配 |
| `RequestTimeTooSkewed` | 服务器时钟漂移 > 15 分钟，`ntpdate ntp.aliyun.com` 校时后重试 |
| 预签名 URL 下载 | 平台的视频播放/前端直连下载走这条链路，失败则功能不可用 |

## 两台服务器共用同一个 bucket 的风险（重要）

测试脚本本身无影响，但如果打算让 **新服务器上的平台实例** 和现有实例
**指向同一个 bucket**，有真实的互踩风险：

- 平台的归档 worker / 本地缓存回收 / 删除逻辑都会对 `shared_tsn/` 前缀做
  **写和删**，而两套实例的数据库互相不知道对方；
- 一边删除架次/文件时会把 OSS 对象一起删掉，另一边数据库里还引用着这个
  对象 → 拉回/播放直接失败。

建议二选一：

1. **新部署用独立 bucket**（最干净，费用差别可忽略）；
2. 新服务器只读旧数据 → 给它配 **只读 RAM 子账号**，并且不启用归档
   （`STORAGE_BACKEND=local`），彻底避免写删。

## 其他注意

- 公网 endpoint 的下行流量按量计费（约 0.5 元/GB），从 OSS 拉 GB 级 pcap
  到私有服务器会产生流量费；阿里云 ECS 同地域内网 endpoint 免流量费。
- 预签名 URL 是给浏览器用的：服务器测试通过 ≠ 办公网浏览器能通，
  如需验证播放功能，把 `--write --keep` 生成的预签名 URL 放到浏览器里试。
