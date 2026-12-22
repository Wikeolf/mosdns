# forward_fakeip：有界异步域名学习

## 配置

保留原来的五个必填参数，现有 YAML 无需修改即可使用默认策略。以下为
`plugins` 列表中的示例；引用的 tag 应替换为实际已定义的解析器和匹配器。

```yaml
- tag: forward_fakeip
  type: forward_fakeip
  args:
    fake_resolver: fake
    real_resolver: real
    domain_set: whitelist
    fakeip_domain_set: fakeiplist
    ip_matcher: geoip_cn

    # 可选；此处显式列出默认值
    max_entries: 4096
    max_concurrent_learns: 4
    learn_timeout: 5
    max_learn_ttl: 21600
```

| 参数 | 默认值 | 说明 |
| --- | ---: | --- |
| `max_entries` | 4096 | 每个插件实例的学习缓存总容量（Real 与 Fake 合计）；满时按 LRU 淘汰。 |
| `max_concurrent_learns` | 4 | 每个实例同时在途的后台 RealIP 学习任务上限。 |
| `learn_timeout` | 5 | 单次学习的取消期限，单位为整数秒。后台任务独立于客户端请求取消；已取消的任务清理完毕后才释放学习槽位。 |
| `max_learn_ttl` | 21600 | 学习结果最大保留时间，单位为整数秒（6 小时）；实际期限不会超过相关 DNS 记录的最小 TTL。 |

上述可选值未配置或为 0 时使用默认值；负数不合法。时间参数填写数字（秒），
不是 `5s` / `6h` 这样的 duration 字符串。

## 解析行为

1. 非 IN 类、非 A/AAAA、多问题及非标准 QUERY 类型请求直接交给 RealIP
   解析器。对单问题 IN A/AAAA 标准 QUERY，静态 `domain_set` 优先，其次为静态 `fakeip_domain_set`；
   命中静态规则时不自动学习，即使已存在学习缓存。
2. 无静态匹配的普通请求，优先检查私有学习缓存。缓存按规范化域名、记录
   类型、查询类、客户端及服务入口等上下文隔离；A 与 AAAA 分开学习。
   ECS、Cookie、Padding 等特殊 EDNS 选项，以及私有插件 marks/KV 状态，
   不安全复用，因此跳过学习缓存与后台学习，保持 FakeIP 路由。DNSSEC
   相关 DO/CD/AD 标志及非法或非标准查询例外，无静态匹配时直接使用 RealIP。
3. 冷查询优先返回 FakeIP，后台并行尝试 RealIP；不会等待成功的 RealIP
   学习后才返回 FakeIP。同一缓存 key 的在途学习合并。达到并发上限时，
   新的未知 key 仍走 FakeIP，但不创建新学习任务，也不排队。若冷查询
   FakeIP 失败，则仅在存在该 key 的在途 RealIP 学习时尝试有界回退；
   超限且无已存在学习任务时返回原失败。回退时保留 RealIP 生成的客户端
   EDNS 响应信息（包括 EDE），不会沿用失败的 FakeIP 分支附加的选项；
   每个等待者获得独立的响应副本。超过学习期限后才完成的响应不会用于
   本次回退。
4. 仅从匹配原查询且有效的 NOERROR 响应推导分类。沿可解析的 CNAME 链，
   所请求地址族的最终有效地址全部命中 `ip_matcher` 才学习为 Real；
   混合命中或全不命中学习为 Fake。在途失败、无记录、NXDOMAIN、
   SERVFAIL、截断、零 TTL、CNAME 循环或冲突（CNAME 所有者同时具有
   A/AAAA 地址记录）等不学习。若 RealIP 已成功取得有效响应，但等待
   取消其他并行工作时超过学习期限，仍可学习该结果；保守从学习 TTL 中
   扣除整次 RealIP 调用的实际耗时（含清理耗时），扣除后须仍大于零。
   插件关闭后，不再更新学习缓存或发布回退响应。
5. 成功学习仅写入私有内存 LRU，不修改任何共享 whitelist/geosite /
   domain_set，不持久化到磁盘。过期自动失效，重启清空。另一客户端
   不再沿用已有客户端的学习结论；原先依赖自动加入共享名单以影响其他
   插件的配置，需要改为明确的静态规则。

## 后台工作范围

学习上下文带有严格后台工作标记，内置 forward、DoH、fallback、dual 和
cache 等参与链路的组件会协作取消、等待相关后台任务结束后释放学习槽位。
DoH 的 HTTP/1.1、HTTP/2、HTTP/3 学习请求使用独立传输池，与普通请求的
池隔离，避免普通请求借用会被学习取消的握手或连接。普通前台请求的调度
不因此改变。此上限约束每个插件实例的学习任务，而非整个 MosDNS 进程的
FD、网络连接或 goroutine 绝对上限：其他共享传输连接池、
不受控的自定义插件和前台并发仍可能占用资源。

## 监控指标

MosDNS API 已启用时，可从其现有 `/metrics` 读取
`mosdns_forward_fakeip_*`，按 `tag` 区分插件实例。

| 指标后缀 | 意义 |
| --- | --- |
| `domain_set_size` / `fakeip_domain_set_size` | 实时有效的 Real / Fake 学习条目数。**旧指标名保留，但不再表示共享静态名单大小。** 两者总和不应超过 `max_entries`。 |
| `learn_inflight` | 目前在途学习数，不应超过 `max_concurrent_learns`。 |
| `learn_coalesced_total` | 被已有在途学习覆盖的重复查询数。 |
| `learn_dropped_total` | 因学习并发容量耗尽或关闭而放弃学习的次数；不代表 FakeIP 请求失败。 |
| `learn_skipped_total` | 因不安全复用的查询或不可学习响应而跳过的次数。 |
| `cache_hit_total` | 命中私有学习缓存的请求数。 |
| `cache_eviction_total` | 因容量压力淘汰分类的累积次数（不含 TTL 过期）。 |
| `domain_learn_total` / `fakeip_domain_learn_total` | 分别成功学习为 Real / Fake 的累积次数。 |
| `domain_learn_failed_total` | 无可用学习分类的次数；兼容旧指标名。 |
| `query_total`, `direct_real_resolve_total`, `direct_fake_resolve_total`, `dual_resolve_total` | 请求总数、直接解析路径计数和首次走 FakeIP 的未知请求计数；`dual_resolve_total` 不保证真的启动了双解析。 |
| `real_resolver_matched_total` | 学习中识别为全部命中 IP 匹配器的 Real 分类数。 |
| `fakeip_domain_learn_failed_total` | 保留旧兼容计数；有界缓存插入不会失败。 |

学习成功不再逐域名输出 Info 日志，常规观察使用这些聚合指标；不应将
每次学习写入 OpenWrt 的 `/tmp` 日志。

## 验证与回滚

本地回归测试使用可控的测试解析器及 127.0.0.1 的 UDP/TCP 监听器，
不需要连接生产 DNS。测试运行环境需允许 loopback bind：

```sh
go test ./plugin/executable/sequence/fakeip -count=10
go test -race ./plugin/executable/sequence/fakeip -count=3
# HTTP/3 本地慢握手、前台请求复用及隔离回归
go test -race ./pkg/upstream -run TestDoHHTTP3BoundedHandshakeIsolation -count=3
```

HTTP/3 慢握手取消及普通请求复用的上述本地回归测试已通过 Race Detector
重复 3 次；此测试不涉及生产网络或真实路由设备。

计划试用前，保存原有二进制和 YAML，先在非关键设备上用相同工作负载观测
新旧行为；确保依赖的原有配置能回滚。记录学习缓存、在途任务、DNS 解析延迟、
进程 RSS、文件描述符与 goroutine 数目，并同时关注 tmpfs 容量和 inode
（`df -h /tmp`、`df -i /tmp`）及系统日志。如果出现异常，停止新实例后
恢复原二进制及 YAML；不要将新增参数直接传给不支持它们的旧版本。

此改动限制动态数据增长、后台并发及学习日志，针对原实现的资源失控风险。
本地测试通过不等同于已确认或修复真实设备 `/tmp` 不可写的根因，现场仍需
通过上述指标及系统日志验证。
