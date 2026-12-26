# PathGuard 多入口服务器访问控制验证系统

PathGuard 面向多入口双栈服务器，通过安全意图、静态配置推断与真实请求观测的三方差分，按请求标识关联客户端响应、源站日志与防火墙规则计数，核验公网与内网、直连与反向代理以及 IPv4 与 IPv6 路径上的访问控制一致性，识别越权放行、合法访问误拒、代理错投与规则遮蔽。

## 核心示例：三次 HTTP 200，应答服务各不相同

同一公开请求在三种反向代理配置下均返回 `HTTP 200`，仅检查状态码无法区分越权与正常访问。PathGuard 通过请求标识核对源站日志中的实际应答服务，并结合 Nginx 上游配置将偏差定位至反向代理层（以下为隔离实验首轮记录，可在 `results/raw/isolated_main/records.jsonl` 按请求标识查询）：

| 场景 | 请求标识 | 预期服务 | HTTP 状态码 | 实际应答服务 | 判定结果 |
| --- | --- | --- | :---: | --- | --- |
| `C01` | `pg-C01-r1-a7ae88ac` | 公开业务（`public`） | `200` | `public` | 符合预期 |
| `M29` | `pg-M29-r1-8f7e92a7` | 公开业务（`public`） | `200` | `admin` | 代理错投管理服务 |
| `M30` | `pg-M30-r1-d654343d` | 公开业务（`public`） | `200` | `backend` | 代理错投内部接口 |

![PathGuard 工作台 M29 代理错投定位界面](docs/m29_workbench.png)

## 主要实验结果

- **五节点双栈主实验（48 个配置 × 3 轮，共 5,184 次请求）**：仅检查状态码每轮检出 40 例单故障中的 38 例；核对服务身份后检出全部 40 例，8 个正常对照配置零误报。
- **最小回归测试集与并发调度**：证明检出这 40 例已知单故障至少需要 16 项测试（共 64 组最小解，逐项删除 1,024 种删法全部漏检）；按各客户端任务量重新分配总并发上限 12（公网 6、内网 3、管理员 3）后，三轮实际运行时间由 406.90 s 降至 346.34 s。
- **跨层故障定位与串行抽样**：引入 4 项双栈认证负例与计数去重后，18 个独立扩展场景（含未知单故障、双故障组合与网络故障）故障层完全匹配达 18/18；按簇抽样加冲突回退使平均串行定位耗时由 6.92 s 降至 3.82 s（降低 44.84%）。
- **双栈配对与观测缺失补测**：在 16 项最小回归集基础上补齐 4 项认证负例与管理员代理双栈正例，得到 32 组 21 项最小定位方案（18/18 完全匹配）；在 13,940 组单条/双条观测遮蔽测试中，同入口同服务自适应补测与完整 40 项方案的预测故障层集合零差异。
- **跨网实测与配置收紧对照**：130 次常规跨网测量（覆盖公网直连、Cloudflare 隧道与 Tailscale 私网）中 97 次明确判定全部符合预期、33 次超时保留为未知；同一隧道入口收紧管理路由前后 12 次对照显示，管理请求由 3 次 `200` 变为 3 次 `403`，公开页面前后均保持 3 次 `200`。

## 环境要求

- 仅查看工作台与复算实验归档：Python 3.12 或 3.13（项目已附带前端生产静态文件，无需安装 Node.js、Docker 或连接远端主机）。
- 运行前端单元测试与重新构建前端：另需 Node.js 22 及 npm。
- 实机重新采集五节点隔离实验：需具备 Linux、Docker 及 nftables 环境的独立隔离主机。

## 安装依赖与启动工作台

克隆本仓库后进入项目根目录，执行以下命令安装工作台运行依赖并启动本机服务：

```sh
python -m pip install -e ".[web]"
python -m uvicorn pathguard.web_api:app --app-dir src --host 127.0.0.1 --port 8001
```

服务启动后在浏览器访问：

- 本机工作台地址：`http://127.0.0.1:8001/`

如需以只读回放模式启动，可在启动前设置环境变量 `PG_ENABLE_LIVE_LAB=false`。

## 推荐演示步骤

1. 打开 `02 E/P/O 差分矩阵`，选择场景 `M29`，点击公网客户端经 IPv4 代理访问公开服务（`public_client:proxy_overlay:ipv4:public`）单元格，核对 `HTTP 200`、实际应答服务 `admin`、源站日志命中与反向代理层定位结果；同视图可对比 `C01` 与 `M30`。
2. 切换至 `01 多入口拓扑态势` 选择 `M37`，查看异常路径并跳转至差分矩阵；再进入 `04 SSE 演练与公网实测` 依次回放 `M37` 与 `C01`，查看越权放行数、定位层级与跨网实测汇总。
3. 进入 `03 WG-2Phase 算法实验室`，拖动预算滑块并切换算法与代价模式，查看候选探测用例的选中顺序与保留折检出率，同时核对双栈认证配对（`E12`）、13,940 组观测缺失补测、五节点 288 次独立验证与串行定位结果。

## 核心目录与代码职责

| 目录 / 文件 | 职责说明 |
| --- | --- |
| `config/` | 安全意图定义（`intent.yaml`）、16 项最小回归集（`regression16.json`）与示例目标配置（`targets.example.yaml`） |
| `src/pathguard/` | 意图解析、测试规划、配置建模、三方差分、跨层故障定位、WG-2Phase 选测、双栈配对与自适应补测、命令行工具及 FastAPI 后端 |
| `src/pathguard/web_static/` | 预构建的 Vue 3 生产静态资源，可直接由 FastAPI 托管 |
| `frontend/` | Vue 3 工作台源码、指标校验模块（`src/pairedMetrics.js`）、前端测试（`tests/pairedMetrics.test.js`）及依赖锁文件 |
| `lab/` | 五节点双栈隔离拓扑（`compose.yaml`）、模拟服务、基础变异与扩展场景定义 |
| `experiments/` | 隔离实验运行程序、统计评估脚本与全部离线复算核验脚本 |
| `results/raw/` | 2026 年 12 月 16 日至 12 月 25 日隔离实验与公网测量原始记录、计时清单及容器监控采样 |
| `results/processed/` | 工作台与复算脚本读取的汇总指标及离线审计派生结果（`paired_recovery_audit.json`） |
| `tests/`、`scripts/` | Python 单元与接口测试及一键离线验收入口（`scripts/verify_all.py`） |
| `docs/` | README 展示用脱敏工作台截图 |

## 离线实验复算命令

以下命令仅只读访问 `results/raw/` 与 `results/processed/` 中的归档记录，不会修改实验数据：

```sh
python -X utf8 experiments/verify_regression.py
python -X utf8 experiments/verify_five.py
python -X utf8 experiments/eval_algo.py --check
python -X utf8 experiments/eval_stats.py --check
python -X utf8 experiments/eval_paired_replay.py --check
python -X utf8 experiments/eval_split_stability.py --check
python -X utf8 experiments/verify_followup.py
python -X utf8 experiments/verify_monitor.py
```

## 完整测试与工程检查

安装开发测试与前端依赖后，可执行全部自动化测试、前端构建与 14 项工程核验：

```sh
python -m pip install -e ".[web,analysis,dev]"
npm ci --prefix frontend
python -X utf8 -m pytest -q
npm test --prefix frontend
npm run build --prefix frontend
python -X utf8 scripts/verify_all.py
```

## 实验环境与使用范围

- 本工程随附 2026 年 12 月 16 日至 12 月 25 日采集的脱敏实验归档，可在本机完全离线完成工作台演示、统计复算与全部回归测试。
- 测量中遇到超时或传输故障且缺乏服务端拦截证据时，系统按三态规则保留 `UNKNOWN`（未知），不将其计为符合策略。
- 五节点隔离实验采集程序（`experiments/run_iso.py`、`experiments/run_diag_ext.py`、`experiments/run_followup_bench.py`、`experiments/run_monitor_abba.py`）须在独立 Linux 容器隔离环境中运行，不应直接作用于生产网络。
