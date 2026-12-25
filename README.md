# PathGuard 多入口服务器访问控制验证系统

PathGuard 面向多入口双栈服务器，通过安全意图、静态配置推断与真实请求观测的三方差分，核验公网与内网、直连与反向代理以及 IPv4 与 IPv6 路径上的一致性，定位越权放行与合法访问误拒，并识别代理错投及规则遮蔽等配置偏差。

## 环境要求

- 仅查看工作台与复算实验归档：Python 3.12 或 3.13（项目已附带前端生产静态文件，无需安装 Node.js、Docker 或连接远端主机）。
- 运行前端单元测试与重新构建前端：另需 Node.js 22 及 npm。
- 实机重新采集五节点隔离实验：需具备 Linux、Docker 及 nftables 环境的独立隔离主机。

## 安装依赖与启动工作台

克隆本仓库或解压工程包后进入项目根目录，执行以下命令安装工作台运行依赖并启动本机服务：

```sh
python -m pip install -e ".[web]"
python -m uvicorn pathguard.web_api:app --app-dir src --host 127.0.0.1 --port 8001
```

服务启动后在浏览器访问：

- 本机工作台地址：`http://127.0.0.1:8001/`

如需以只读回放模式启动，可在启动前设置环境变量 `PG_ENABLE_LIVE_LAB=false`。

## 推荐演示步骤

1. 在“多入口拓扑态势”选择场景 `M37`，查看异常路径并跳转至“E/P/O 差分矩阵”，逐项核对预期动作、静态推断、实际观测、服务身份标识与规则计数增量。
2. 在“SSE 演练与公网实测”依次回放 `M37` 与正常对照 `C01`，对比越权放行数、定位层级与修复差异，并查看公网跨网测量汇总与未知样本保留机制。
3. 在“WG-2Phase 算法实验室”拖动预算滑块并切换算法与代价模式，实时查看候选探测用例的选中顺序与保留折检出率，同时核对双栈认证配对（E12）、13,940 组观测缺失补测、五节点 288 次独立验证与串行定位结果。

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
