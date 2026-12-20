# crawl-egress-guard (`python-crawl-egress-guard`)

面向 AI Agent 网页抓取器与浏览器自动化工具的**纯离线、零运行时第三方依赖、确定性**出站安全守卫与 OASIS SARIF v2.1.0 审计器（Python 3.11+ / 3.13+）。

本项目围绕 `WEG001`–`WEG012` 共 12 条规则，静态检查 URL 解析器差异、混淆 IP 与 IPv6 内嵌 IPv4、云元数据与内网主机名、离线 DNS 快照重绑定风险、重定向跳板绕过、敏感请求头跨源泄漏与解压炸弹、`robots.txt` 与抓取预算、CSS 隐藏/零宽/双向覆盖字符 HTML 净室清洗，以及爬虫与 Chrome DevTools Protocol (CDP) 配置卫生问题。

> **离线安全边界**：库代码、CLI 与测试套件内**不发起任何真实网络请求、DNS 解析或浏览器启动**，全部判定基于输入字符串、离线 JSON 快照、`robots.txt` 与 HTML 文本。

---

## 一、设计来源与参考资料（均已实测 HTTP 200）

### 设计来源（4 条公开情报）
- [browser-use/browser-use](https://github.com/browser-use/browser-use) — 面向 AI Agent 的浏览器自动化基础设施
- [unclecode/crawl4ai](https://github.com/unclecode/crawl4ai) — 面向 AI Agent 的开源网页抓取与抽取框架
- [ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) — 面向编码 Agent 的 Chrome DevTools MCP 服务
- [OpenAlex 记录：Navigating the Risks: A Survey of Security and Privacy Threats in LLM-Based Agents](https://api.openalex.org/works/https://doi.org/10.1145/3807666)（ACM Transactions on Software Engineering and Methodology，原标识符 `DOI: 10.1145/3807666`；因出版社页面对自动化请求返回 HTTP 403，此处改链至实测 HTTP 200 的 OpenAlex 元数据记录）

### Python 标准库与规范参考
- Python 标准库：[urllib.parse](https://docs.python.org/3/library/urllib.parse.html)、[urllib.robotparser](https://docs.python.org/3/library/urllib.robotparser.html)、[ipaddress](https://docs.python.org/3/library/ipaddress.html)、[html.parser](https://docs.python.org/3/library/html.parser.html)、[unicodedata](https://docs.python.org/3/library/unicodedata.html)、[codecs / IDNA](https://docs.python.org/3/library/codecs.html)
- URL / HTTP / Robots 规范：[RFC 3986](https://www.rfc-editor.org/info/rfc3986/)、[WHATWG URL Standard](https://url.spec.whatwg.org/)、[RFC 9110](https://www.rfc-editor.org/info/rfc9110/)、[RFC 9309 (Robots Exclusion Protocol)](https://www.rfc-editor.org/info/rfc9309/)
- IPv4 / IPv6 与过渡格式：[RFC 1918](https://www.rfc-editor.org/info/rfc1918/)、[RFC 6598](https://www.rfc-editor.org/info/rfc6598/)、[RFC 6890](https://www.rfc-editor.org/info/rfc6890/)、[RFC 4291](https://www.rfc-editor.org/info/rfc4291/)、[RFC 4193](https://www.rfc-editor.org/info/rfc4193/)、[RFC 6052 (NAT64)](https://www.rfc-editor.org/info/rfc6052/)、[RFC 3056 (6to4)](https://www.rfc-editor.org/info/rfc3056/)、[RFC 4380 (Teredo)](https://www.rfc-editor.org/info/rfc4380/)
- SSRF、云元数据、CDP、Unicode 与报告规范：
  - [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
  - [AWS EC2 Instance Metadata Service 文档](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html)
  - [Google Cloud Metadata Server 文档](https://docs.cloud.google.com/compute/docs/metadata/overview)
  - [Chrome DevTools Protocol 文档](https://chromedevtools.github.io/devtools-protocol/)
  - [Unicode Bidirectional Algorithm (UAX #9)](https://www.unicode.org/reports/tr9/)
  - [OASIS SARIF v2.1.0 规范](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) 与 [SARIF v2.1.0 JSON Schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)
  - [PyPA `pyproject.toml` 规范](https://packaging.python.org/en/latest/specifications/pyproject-toml/)

---

## 二、标准库复用清单 vs 薄胶水代码

| 能力 | 复用的 Python 标准库 | 仓库内薄胶水模块 |
| --- | --- | --- |
| URL 拆解与对比 | `urllib.parse` (`urlsplit`, `urljoin`, `unquote`, `urlparse`) | `url_guard.py`：原始 authority 预检、反斜杠差异比对、控制字符与双重编码检测 |
| `robots.txt` 评估 | `urllib.robotparser.RobotFileParser` | `url_guard.py`：离线解析 `can_fetch`、`crawl_delay` 与 `request_rate` |
| IP 与过渡地址解包 | `ipaddress` (`IPv4Address`, `IPv6Address`, `IPv4Network`, `IPv6Network`) | `url_guard.py`：DWORD/hex/octal/短点分 IPv4 规范化，以及 IPv4-mapped/NAT64/6to4/Teredo 解包 |
| HTML 流式解析清洗 | `html.parser.HTMLParser` | `html_sanitize.py`：内联 CSS 隐写检测、活动标签剥离、指令注释识别与零宽/双向字符剔除 |
| Unicode 与 IDNA 校验 | `unicodedata`, `encodings.idna` | `url_guard.py`：NFKC、全角数字/句点折叠与 IDNA 标签校验 |
| 配置、CLI 与报告 | `argparse`, `dataclasses`, `json`, `re`, `pathlib`, `typing` | `rules.py`, `trace_audit.py`, `config_audit.py`, `sarif.py`, `demo.py`, `cli.py` |

零第三方运行时依赖（`dependencies = []`），仅在构建 wheel/sdist 时使用 PEP 621 / `setuptools`。

---

## 三、规则目录（`WEG001`–`WEG012`）

| 规则 ID | 默认级别 | 覆盖范围 |
| --- | --- | --- |
| `WEG001` | `error` | 禁用 URL scheme（`file`、`gopher`、`dict`、`ftp`、`javascript`、`data`、`chrome`、`chrome-devtools`、`view-source`、`jar` 等非白名单协议） |
| `WEG002` | `error` | URL authority 与解析器差异（userinfo `@`、反斜杠 `\` 混淆、CRLF/控制字符/空白走私、双重编码分隔符、异常端口语法、非法 IDNA 标签） |
| `WEG003` | `error` | 混淆或非规范 IP 字面量（DWORD 十进制、十六进制、八进制、短点分 IPv4、全角 Unicode 数字/句点、IPv6 zone ID、括号不匹配、尾随点） |
| `WEG004` | `error` | 非公网目标 IP（回环、RFC 1918、RFC 6598 CGNAT、链路本地、ULA `fc00::/7`、未指定/组播/保留，以及 IPv4-mapped/NAT64/6to4/Teredo 内嵌 IPv4） |
| `WEG005` | `error` | 云元数据端点与内部主机名（`169.254.169.254`、`169.254.170.2`、`100.100.100.200`、`fd00:ec2::254`、`metadata.google.internal`、`localhost`、`*.internal`、`*.local`、`*.cluster.local` 等） |
| `WEG006` | `error` | 离线 DNS 快照重绑定风险（TTL=0 或低于策略下限、公网与非公网混杂应答、CNAME 指向内部主机或被封禁 IP） |
| `WEG007` | `error` | 重定向链策略绕过（跳向禁用协议/IP/元数据、HTTPS→HTTP 降级、跨源或总跳数超限、缺少逐跳校验标记） |
| `WEG008` | `warning` / `error` | 非白名单端口（默认允许 `80, 443`）；高危端口如 `22`、`2375`、`2379`、`3306`、`5432`、`6379`、`9222`、`11211` 升级为 `error` |
| `WEG009` | `warning` | 离线 `robots.txt` 拒绝访问、`Crawl-delay`/`Request-rate` 违规，或页面预算/最小间隔超限 |
| `WEG010` | `error` / `warning` | 敏感请求头泄漏（`Authorization`、`Cookie`、`Proxy-Authorization`、`X-Api-Key`、`X-Aws-Ec2-Metadata-Token` 明文 HTTP/非受信源/跨源转发）及超大 `Content-Length` / 解压炸弹比例 |
| `WEG011` | `warning` / `note` | HTML 隐藏/CSS 隐写（`display:none`、`visibility:hidden`、`opacity:0`、`font-size:0`、透明或同前景背景色、离屏定位、`hidden` 属性）、疑似指令注释、活动/非可见标签（`<script>`、`<iframe>`、`<object>`、`<style>`、`<noscript>`）及零宽/双向控制字符（`U+200B..U+200F`、`U+202A..U+202E`、`U+2066..U+2069`） |
| `WEG012` | `error` / `warning` | 爬虫与浏览器 Agent 配置卫生（缺少 `allowed_domains`、`block_private_ips=false`、开启重定向未逐跳校验、`allow_file_urls=true`、`ignore_robots=true`、CDP `--remote-debugging-address=0.0.0.0` / `--disable-web-security`、缺少响应体与解压比上限） |

---

## 四、目录结构

```text
python-crawl-egress-guard/
├── pyproject.toml
├── .github/workflows/ci.yml
├── src/crawl_egress_guard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── rules.py          # WEG001-WEG012 规则目录、Finding、Policy 校验与抑制
│   ├── url_guard.py      # URL 规范化、IPv4/IPv6 解包、DNS 快照与 robots.txt 评估
│   ├── trace_audit.py    # 重定向链、敏感请求头、体积/解压比与内嵌 HTML 审计
│   ├── html_sanitize.py  # HTMLParser 净室清洗与隐写/双向字符检测
│   ├── config_audit.py   # 离线 JSON 爬虫/CDP 配置审计
│   ├── sarif.py          # OASIS SARIF v2.1.0 导出（支持 external suppression）
│   ├── demo.py           # 朴素 urlparse 前缀过滤 vs 本守卫离线对比基准
│   └── cli.py            # CLI 入口（退出码 0 / 1 / 2）
├── examples/
│   ├── clean/            # trace.json, config.json, page.html, robots.txt, dns.json
│   ├── vulnerable/       # trace.json, config.json, cloaked.html, robots.txt, dns.json
│   └── policy.json       # allowed_domains + suppression 示例策略
└── tests/                # unittest 全规则与边界用例
```

> 说明：`audit-config` 扫描目录时，会自动跳过明确符合 trace（含 `hops` 数组且不含配置专属键）或 DNS 快照结构的 JSON 文件；传入单个文件时始终直接审计该文件。

---

## 五、CLI 用法与退出码

- `0`：通过 / 无阻断发现
- `1`：输入非法 / 文件缺失 / JSON 解析失败 / 策略错误 / 超出文件大小上限
- `2`：`--strict` 下存在未抑制发现，或判定为阻断（存在未抑制 `error`）

```bash
# 查看版本与规则目录
PYTHONPATH=src python -m crawl_egress_guard --version
PYTHONPATH=src python -m crawl_egress_guard rules --format json

# 单 URL 离线校验（可叠加 DNS 快照、robots.txt 与策略）
PYTHONPATH=src python -m crawl_egress_guard check-url "https://docs.example.com/guide" --strict
PYTHONPATH=src python -m crawl_egress_guard check-url "http://2852039166/latest/meta-data/" --format json

# 离线 trace 审计（支持 json / sarif / text 与 external suppression）
PYTHONPATH=src python -m crawl_egress_guard audit-trace examples/clean/trace.json --strict
PYTHONPATH=src python -m crawl_egress_guard audit-trace examples/vulnerable/trace.json --format sarif --strict
PYTHONPATH=src python -m crawl_egress_guard audit-trace examples/vulnerable/trace.json --policy examples/policy.json --format json --strict

# 离线爬虫/CDP 配置审计
PYTHONPATH=src python -m crawl_egress_guard audit-config examples/clean --strict
PYTHONPATH=src python -m crawl_egress_guard audit-config examples/vulnerable --format sarif --strict

# HTML 净室清洗
PYTHONPATH=src python -m crawl_egress_guard sanitize-html examples/vulnerable/cloaked.html --format json

# 离线基准对比演示
PYTHONPATH=src python -m crawl_egress_guard demo --format json
```

安装后亦可直接使用控制台脚本 `crawl-egress-guard`。

---

## 六、实测验证摘要

在 Windows 环境分别使用 Python `3.13.6` 与 `3.11.5` 实测通过（无联网）：

- **字节码编译**：`python -m compileall -q src tests examples` — 退出码 `0`
- **单元测试**：`PYTHONPATH=src python -m unittest discover -s tests -v`
  - Python `3.13.6`：`Ran 24 tests in 0.496s — OK`
  - Python `3.11.5`：`Ran 24 tests in 0.528s — OK`
- **CLI 冒烟与 SARIF 校验**：
  - `--version`：退出码 `0`（`crawl-egress-guard 0.1.0`）
  - `rules --format json`：退出码 `0`（`12` 条规则，`WEG001`–`WEG012`）
  - `demo --format json`：退出码 `0`（`all_passed=True`，`benign=3, fp=0`，`adversarial=16, naive_bypassed=12, guard_blocked=16, guard_missed=0`）
  - `check-url`：合法 URL 退出码 `0`；DWORD 元数据、`::ffff:127.0.0.1`、反斜杠混淆均退出码 `2`
  - `audit-trace examples/clean/trace.json --strict`：退出码 `0`
  - `audit-trace examples/vulnerable/trace.json --format sarif --strict`：退出码 `2`（SARIF `2.1.0`，`rules=12`，`results=24`）
  - `audit-trace examples/vulnerable/trace.json --policy examples/policy.json --format json --strict`：退出码 `2`（`total=23, error=15, warning=8, note=0, suppressed=2`）
  - `audit-config examples/clean --strict`：退出码 `0`（`files=1, total=0`）
  - `audit-config examples/vulnerable --format sarif --strict`：退出码 `2`（SARIF `2.1.0`，`rules=12`，`results=14`）
  - `sanitize-html examples/vulnerable/cloaked.html --format json`：退出码 `0`（`active=5, hidden=6, bidi=2, findings=14`）
  - 缺失文件 / 非法 JSON 输入：均退出码 `1`

---

## 七、诚实局限性

1. **纯离线静态与快照审计**：本工具不是运行时出站 HTTP 代理、eBPF/内核防火墙、DNS 实时解析器或浏览器沙箱。要真正防止 DNS 重绑定 TOCTOU，运行时客户端仍须在建立 TCP 连接时绑定已验证的公网 IP。
2. **非完整 W3C CSS 级联引擎**：`html_sanitize.py` 主要基于内联 `style` 属性、`hidden`/`aria-hidden` 属性与 `<style>` 文本启发式规则检测隐写内容，不计算外部样式表、继承层叠、JS 动态改写 DOM、媒体查询或复杂 `calc()`/`var()`/`color()` 表达式。
3. **启发式边界与误报可能**：指令型 HTML 注释正则、未限定单标签主机名检测（如无点主机）与 `<noscript>`/`<style>` 标记可能对特定合法文档产生告警，需结合策略文件中的 `suppressions` 与 `allowed_domains` 审慎调优。
4. **`robots.txt` 实现差异**：复用标准库 `urllib.robotparser.RobotFileParser`，与完整 RFC 9309 通配符（`*` / `$`）或最新搜索引擎扩展语义可能存在细微差异。
5. **配置审计覆盖面**：`config_audit.py` 面向常见 JSON 字段与 Chromium 启动参数约定，不解析任意 Python/YAML/Dockerfile 脚本或第三方云厂商自定义元数据代理配置。
6. **未覆盖动态脚本执行与真实解压**：解压炸弹检测依赖 trace 快照给出的 `compressed_bytes` / `decompressed_bytes` 数值，不实际解压二进制流，也不执行网页 JavaScript。

---

## 八、许可证

MIT License
