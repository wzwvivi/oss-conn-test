#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""阿里云 OSS 连通性测试脚本（TSN 平台部署前检查）。

用途
----
在新服务器上部署 TSN 日志分析平台之前，验证该服务器能否正常访问
阿里云 OSS，以及凭据 / bucket / 网络 / 时钟等是否满足平台运行要求。

安全性
------
- 默认 **只读**：只做 DNS / TCP / 鉴权 / bucket 信息 / 前缀列举，不写任何对象。
- 加 ``--write`` 时也只在隔离前缀 ``__conn_test__/`` 下写入一个探针文件，
  做完 上传→HEAD→预签名下载→删除 全链路后自动清理。
- 绝不触碰平台生产前缀 ``shared_tsn/`` 下的任何对象。

配置来源（优先级从高到低）
------------------------
1. 命令行参数 ``--endpoint/--bucket/--ak/--sk``
2. ``--env-file`` 指定的 .env 文件（可直接指向平台的 backend/.env）
3. 进程环境变量（与平台同名）：
   OSS_ACCESS_KEY_ID / OSS_ACCESS_KEY_SECRET / OSS_BUCKET / OSS_ENDPOINT / OSS_REGION

用法
----
    pip install oss2
    # 只读检查（推荐先跑这个）
    python oss_conn_test.py --env-file /path/to/backend/.env
    # 完整读写链路（写入 1MB 探针到 __conn_test__/ 并自动删除）
    python oss_conn_test.py --env-file /path/to/backend/.env --write
    # 带宽粗测（探针加大到 32MB）
    python oss_conn_test.py --env-file /path/to/backend/.env --write --size-mb 32

退出码：0=全部通过；1=有步骤失败；2=配置错误。
"""
from __future__ import annotations

import argparse
import hashlib
import os
import socket
import sys
import time
import uuid
from urllib.parse import urlparse
from urllib.request import urlopen

PROBE_PREFIX = "__conn_test__/"      # 写测试的隔离前缀，与平台 shared_tsn/ 完全分离
PLATFORM_PREFIX = "shared_tsn/"      # 平台生产数据前缀（只读列举用）

OK, FAIL, WARN, SKIP = "[ OK ]", "[FAIL]", "[WARN]", "[SKIP]"


def mask(secret: str) -> str:
    if not secret:
        return "(未设置)"
    if len(secret) <= 8:
        return "****"
    return secret[:4] + "****" + secret[-4:]


def load_env_file(path: str) -> dict:
    """解析 KEY=VALUE 格式的 .env（支持注释 / 引号），只取本脚本关心的键。"""
    wanted = {
        "STORAGE_BACKEND", "OSS_ACCESS_KEY_ID", "OSS_ACCESS_KEY_SECRET",
        "OSS_BUCKET", "OSS_ENDPOINT", "OSS_REGION",
    }
    out = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            if k not in wanted:
                continue
            v = v.strip().strip('"').strip("'")
            out[k] = v
    return out


class Report:
    def __init__(self):
        self.rows = []          # (status, name, detail, seconds)
        self.failed = False

    def add(self, status, name, detail="", seconds=None):
        self.rows.append((status, name, detail, seconds))
        if status == FAIL:
            self.failed = True
        t = "" if seconds is None else f"  ({seconds*1000:.0f} ms)"
        print(f"{status} {name}{t}")
        if detail:
            for ln in str(detail).splitlines():
                print(f"       {ln}")

    def summary(self):
        print()
        print("=" * 62)
        n_ok = sum(1 for r in self.rows if r[0] == OK)
        n_fail = sum(1 for r in self.rows if r[0] == FAIL)
        n_warn = sum(1 for r in self.rows if r[0] == WARN)
        verdict = "全部通过，可以在这台服务器上使用该 OSS 配置" if not self.failed \
            else "存在失败项，请按上方提示排查后重试"
        print(f"结果: {n_ok} OK / {n_warn} WARN / {n_fail} FAIL -> {verdict}")
        print("=" * 62)


def parse_args():
    p = argparse.ArgumentParser(description="阿里云 OSS 连通性测试（默认只读）")
    p.add_argument("--env-file", help="从 .env 文件读取 OSS_* 配置（可直接指向 backend/.env）")
    p.add_argument("--endpoint", help="覆盖 OSS_ENDPOINT，如 https://oss-cn-beijing.aliyuncs.com")
    p.add_argument("--bucket", help="覆盖 OSS_BUCKET")
    p.add_argument("--ak", help="覆盖 OSS_ACCESS_KEY_ID")
    p.add_argument("--sk", help="覆盖 OSS_ACCESS_KEY_SECRET")
    p.add_argument("--prefix", default=PLATFORM_PREFIX,
                   help=f"只读列举使用的前缀（默认 {PLATFORM_PREFIX}）")
    p.add_argument("--write", action="store_true",
                   help=f"启用写链路测试（只写 {PROBE_PREFIX} 前缀，完成后自动删除）")
    p.add_argument("--size-mb", type=int, default=1,
                   help="写测试探针大小 MB（默认 1，上限 512；调大可粗测带宽）")
    p.add_argument("--keep", action="store_true",
                   help="写测试后保留探针对象（默认自动删除）")
    p.add_argument("--timeout", type=int, default=15, help="网络超时秒数（默认 15）")
    return p.parse_args()


def main():
    # Windows 控制台默认 GBK, 统一成 UTF-8 避免中文乱码; Linux 上本来就是 UTF-8
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    args = parse_args()
    rep = Report()
    print("阿里云 OSS 连通性测试  (默认只读; --write 才会写入隔离前缀)")
    print("-" * 62)

    # ---------- 1. 配置收集 ----------
    envfile = {}
    if args.env_file:
        try:
            envfile = load_env_file(args.env_file)
        except OSError as e:
            rep.add(FAIL, "读取 --env-file", f"{args.env_file}: {e}")
            rep.summary()
            return 2

    def cfg(key, cli_val=None, default=""):
        if cli_val:
            return cli_val.strip()
        if key in envfile:
            return envfile[key].strip()
        return os.environ.get(key, default).strip()

    ak = cfg("OSS_ACCESS_KEY_ID", args.ak)
    sk = cfg("OSS_ACCESS_KEY_SECRET", args.sk)
    bucket_name = cfg("OSS_BUCKET", args.bucket)
    endpoint = cfg("OSS_ENDPOINT", args.endpoint, "https://oss-cn-beijing.aliyuncs.com")
    region = cfg("OSS_REGION", None, "")
    backend = cfg("STORAGE_BACKEND", None, "")

    missing = [n for n, v in [("OSS_ACCESS_KEY_ID", ak), ("OSS_ACCESS_KEY_SECRET", sk),
                              ("OSS_BUCKET", bucket_name), ("OSS_ENDPOINT", endpoint)] if not v]
    if missing:
        rep.add(FAIL, "配置完整性", "缺少: " + ", ".join(missing))
        rep.summary()
        return 2

    detail = (f"endpoint={endpoint}\nbucket={bucket_name}  region={region or '(未设置)'}\n"
              f"AccessKeyId={mask(ak)}  Secret={mask(sk)}")
    if backend and backend != "hybrid":
        detail += f"\n注意: STORAGE_BACKEND={backend} (平台只有 hybrid 才会真正走 OSS)"
    rep.add(OK, "配置完整性", detail)

    # ---------- 2. endpoint 解析 ----------
    parsed = urlparse(endpoint if "://" in endpoint else "https://" + endpoint)
    host = parsed.netloc or parsed.path
    port = 443 if (parsed.scheme or "https") == "https" else 80
    if "-internal." in host:
        rep.add(WARN, "endpoint 类型",
                "这是【内网 endpoint】，只有同地域的阿里云 ECS 才能访问。\n"
                "私有服务器 / 本地机房请改用公网 endpoint（去掉 -internal）。")
    else:
        rep.add(OK, "endpoint 类型", f"公网 endpoint: {host}")
    if region and region not in host:
        rep.add(WARN, "region 与 endpoint 匹配",
                f"OSS_REGION={region} 但 endpoint 是 {host}，请确认二者是同一地域")

    # ---------- 3. DNS ----------
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        ips = sorted({i[4][0] for i in infos})
        rep.add(OK, "DNS 解析", f"{host} -> {', '.join(ips[:4])}", time.perf_counter() - t0)
    except OSError as e:
        rep.add(FAIL, "DNS 解析", f"{host}: {e}\n排查: 服务器 DNS 配置 / 是否能出公网")
        rep.summary()
        return 1

    # ---------- 4. TCP ----------
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=args.timeout):
            pass
        rep.add(OK, f"TCP 连接 {host}:{port}", "", time.perf_counter() - t0)
    except OSError as e:
        rep.add(FAIL, f"TCP 连接 {host}:{port}",
                f"{e}\n排查: 防火墙出方向 443 / 代理设置 / 安全组")
        rep.summary()
        return 1

    # ---------- 5. SDK 初始化 ----------
    try:
        import oss2  # noqa: E402
    except ImportError:
        rep.add(FAIL, "oss2 SDK", "未安装。请先: pip install oss2")
        rep.summary()
        return 1
    rep.add(OK, "oss2 SDK", f"version {getattr(oss2, '__version__', '?')}")

    auth = oss2.Auth(ak, sk)
    bucket = oss2.Bucket(auth, endpoint, bucket_name, connect_timeout=args.timeout)

    def classify_oss_error(e) -> str:
        code = getattr(e, "code", "") or ""
        status = getattr(e, "status", "")
        hints = {
            "InvalidAccessKeyId": "AccessKeyId 不存在或已禁用（OSS_ACCESS_KEY_ID 配错）",
            "SignatureDoesNotMatch": "签名不匹配（OSS_ACCESS_KEY_SECRET 配错）",
            "AccessDenied": "鉴权通过但权限不足（RAM 子账号缺少该操作的授权）",
            "NoSuchBucket": "bucket 不存在（名字拼错，或 endpoint 地域与 bucket 不符）",
            "RequestTimeTooSkewed": "本机时钟与 OSS 服务器相差超过 15 分钟。\n"
                                     "修复: ntpdate ntp.aliyun.com 或 chrony 校时后重试",
        }
        hint = hints.get(code, "")
        return f"HTTP {status} {code}" + (f"\n{hint}" if hint else "")

    # ---------- 6. 鉴权 + bucket 信息 ----------
    t0 = time.perf_counter()
    try:
        info = bucket.get_bucket_info()
        rep.add(OK, "鉴权 + GetBucketInfo",
                f"bucket={info.name}  location={info.location}  "
                f"storage_class={info.storage_class}",
                time.perf_counter() - t0)
    except oss2.exceptions.RequestError as e:
        # 注意: RequestError 是 OssError 的子类, 必须先捕获
        rep.add(FAIL, "鉴权 + GetBucketInfo",
                f"网络错误: {e}\n排查: TLS 拦截 / 代理 / MTU / 丢包")
        rep.summary()
        return 1
    except oss2.exceptions.OssError as e:
        if getattr(e, "code", "") == "AccessDenied":
            # RAM key 可能没有 GetBucketInfo 权限，降级用 list 验证鉴权
            try:
                bucket.list_objects(max_keys=1)
                rep.add(WARN, "鉴权 + GetBucketInfo",
                        "凭据有效，但缺 GetBucketInfo 权限（不影响平台运行）",
                        time.perf_counter() - t0)
            except oss2.exceptions.OssError as e2:
                rep.add(FAIL, "鉴权", classify_oss_error(e2))
                rep.summary()
                return 1
        else:
            rep.add(FAIL, "鉴权 + GetBucketInfo", classify_oss_error(e))
            rep.summary()
            return 1

    # ---------- 7. 只读列举平台前缀 ----------
    t0 = time.perf_counter()
    try:
        listing = bucket.list_objects(prefix=args.prefix, max_keys=10)
        objs = listing.object_list
        total = sum(o.size for o in objs)
        more = " (还有更多，仅显示首页)" if listing.is_truncated else ""
        lines = [f"{args.prefix} 下对象（前 {len(objs)} 个，共 {total/1024/1024:.1f} MB）{more}:"]
        for o in objs[:5]:
            lines.append(f"  {o.key}  {o.size/1024/1024:.1f} MB")
        if not objs:
            lines = [f"{args.prefix} 下暂无对象（新 bucket 或前缀不同，属正常）"]
        rep.add(OK, "只读列举", "\n".join(lines), time.perf_counter() - t0)
    except oss2.exceptions.OssError as e:
        # 列举权限并非平台必需（平台只 put/get/head/delete），失败只警告
        rep.add(WARN, "只读列举", classify_oss_error(e) + "\n平台运行不强依赖 List 权限，可忽略")

    # ---------- 8. 写链路（可选） ----------
    if not args.write:
        rep.add(SKIP, "写链路测试", "未启用。加 --write 可做 上传->下载->删除 全链路验证")
    else:
        size_mb = max(1, min(args.size_mb, 512))
        # 1MB 随机块重复拼接: 对连通性/带宽测试足够, 且大探针也不用生成太多随机数
        payload = os.urandom(1024 * 1024) * size_mb
        sha_up = hashlib.sha256(payload).hexdigest()
        probe_key = (f"{PROBE_PREFIX}{socket.gethostname()}-"
                     f"{time.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}.bin")

        # 8a. 上传
        t0 = time.perf_counter()
        try:
            bucket.put_object(probe_key, payload)
            dt = time.perf_counter() - t0
            rep.add(OK, f"上传探针 {size_mb} MB",
                    f"key={probe_key}\n速率约 {size_mb/dt:.1f} MB/s", dt)
        except oss2.exceptions.OssError as e:
            rep.add(FAIL, "上传探针", classify_oss_error(e)
                    + "\n平台归档 (archive_worker) 需要 PutObject 权限")
            rep.summary()
            return 1

        # 8b. HEAD 校验
        t0 = time.perf_counter()
        try:
            head = bucket.head_object(probe_key)
            ok_size = head.content_length == len(payload)
            rep.add(OK if ok_size else FAIL, "HEAD 校验",
                    f"content_length={head.content_length} (期望 {len(payload)})",
                    time.perf_counter() - t0)
        except oss2.exceptions.OssError as e:
            rep.add(FAIL, "HEAD 校验", classify_oss_error(e))

        # 8c. 预签名 GET（平台视频播放 / 前端直连下载走这条链路）
        t0 = time.perf_counter()
        try:
            url = bucket.sign_url("GET", probe_key, 300)
            with urlopen(url, timeout=args.timeout) as resp:
                data = resp.read()
            dt = time.perf_counter() - t0
            sha_down = hashlib.sha256(data).hexdigest()
            if sha_down == sha_up:
                rep.add(OK, "预签名 URL 下载 + sha256 校验",
                        f"速率约 {size_mb/dt:.1f} MB/s\n"
                        "注意: 浏览器视频播放使用同类 URL，服务器可用不代表办公网可用，\n"
                        "如需验证办公网播放，请在浏览器中打开预签名 URL 测试", dt)
            else:
                rep.add(FAIL, "预签名 URL 下载", "sha256 不一致，数据损坏")
        except Exception as e:  # urlopen 抛的是 URLError/HTTPError
            rep.add(FAIL, "预签名 URL 下载", f"{e}")

        # 8d. 清理
        if args.keep:
            rep.add(WARN, "清理探针", f"--keep 已指定，保留 {probe_key}")
        else:
            t0 = time.perf_counter()
            try:
                bucket.delete_object(probe_key)
                try:
                    bucket.head_object(probe_key)
                    rep.add(WARN, "清理探针", "删除后仍能 HEAD 到（bucket 可能开了版本控制）")
                except oss2.exceptions.NotFound:
                    rep.add(OK, "清理探针", "已删除，OSS 无残留", time.perf_counter() - t0)
            except oss2.exceptions.OssError as e:
                rep.add(WARN, "清理探针",
                        classify_oss_error(e) + f"\n请手动删除 {probe_key}")

    rep.summary()
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
