# 可嵌入式人机验证首版（Human Check v1）

本仓库实现了 [PROPOSAL.md](PROPOSAL.md) 与 [IMPLEMENTATION.md](IMPLEMENTATION.md) 约定的首版交付内容：

- **验证服务与跨域 iframe 组件**（`src/verifier/`）：默认运行于 `http://127.0.0.1:4200`
- **独立可嵌入浏览器 SDK**（`src/sdk/human-check.js`、`src/sdk/human-check.d.ts`）
- **默认独立组件演示**（`src/widget-demo/`）：默认运行于 `http://localhost:4100`（与验证服务不同站点、不同来源，首页按钮为“开始安全验证”，无注册/邮箱/收件箱流程；默认 `VERIFIER_MODE=strict`，缺少有效 Turnstile 密钥时显示“验证尚未配置”并禁用按钮，配置后经服务端校验 Turnstile 与一次性凭证核销方可通过）
- **显式开发流程演示**（`src/scripts/start-flow-demo.ts`）：仅运行 `npm run start:flow-demo` 时启用（`VERIFIER_MODE=dev-flow-demo`），页面明确标注仅演示嵌入与核销流程、不具备真实人机识别能力，生产禁止使用
- **Turnstile 适配器**（`src/verifier/turnstile.ts`）：严格模式与生产环境的唯一通过路径，固定使用 UUIDv4 `idempotency_key`（单次网络重试复用同一 UUID），`fetch` 使用 `redirect: 'error'` 拒绝重定向，严格校验 `success`、验证组件主机名（`VERIFIER_ORIGIN` 的 hostname）、`action` 与必选事务 `cdata`；严格模式（含非生产默认）与生产均拒绝 Cloudflare 官方测试密钥及非批准 Siteverify 端点，且切换到 `strict` 后会拒绝缺少 `provider` 证明记录的旧凭证与旧账本重试
- **旧版邮箱注册示例**（`src/demo-app/` + `src/scripts/start-legacy-email.ts`）：仅在显式运行 `npm run start:legacy-email` 时启用（默认不进入 `npm start` 体验）
- **生产存储适配与迁移**：PostgreSQL 迁移（`migrations/postgres/001_init.sql`）、`PostgresStateStore`、Redis Lua 限额脚本（`redis/rate_limit.lua`）、`RedisRateLimiter`
- **零外部依赖本地运行与测试**：使用 Node.js 24 原生 TypeScript 类型擦除、`node:sqlite` WAL 事务存储与 `node:test`

> 本地当前环境无 PostgreSQL、Redis、Docker 及浏览器/无头浏览器运行时，因此本地启动与 CI 测试默认使用镜像结构的 SQLite 原子事务存储与窗口限流器，同时保留生产 PostgreSQL/Redis 适配器及契约测试。

## 快速启动（本地开发演示）

要求：`Node.js >= 24.0.0`

```bash
# 默认严格模式演示：未配置 Turnstile 时首页显示「验证尚未配置」并禁用「开始安全验证」，后端拒绝签发任何绕过凭证
npm start

# 配置针对验证组件域名的 Turnstile 凭据后启用真实验证（请保留引号，避免 shell 解析尖括号）
TURNSTILE_ENABLED=true TURNSTILE_SITE_KEY="your-site-key" TURNSTILE_SECRET_KEY="your-secret-key" npm start

# 仅启动验证服务或独立演示页（开发默认均使用 SQLite，且站点/动作默认值已对齐）
npm run start:verifier
npm run start:widget-demo

# 显式启动开发流程演示（仅演示嵌入与核销流程，不具备真实人机识别能力，生产禁止使用）
npm run start:flow-demo

# 显式启动旧版邮箱注册与开发收件箱示例（默认不启用）
npm run start:legacy-email
```

> `npm start` **不会启动**旧版邮箱注册演示。`npm start`、`npm run start:widget-demo`、`npm run start:flow-demo`、`npm run start:legacy-email` 与 `npm run start:demo` 仅限本地开发演示，在 `APP_ENV=production` 下会拒绝启动。生产环境请按下方“数据库迁移与生产启动”运行 `npm run start:verifier`。

仅在显式 `npm run start:flow-demo` 下可通过 `POLICY_PROFILE` 切换流程分支（**生产环境与 strict 模式均不会跳过 Turnstile**）：

```bash
POLICY_PROFILE=balanced npm run start:flow-demo
POLICY_PROFILE=demo-confirm npm run start:flow-demo
POLICY_PROFILE=demo-low npm run start:flow-demo
```

## 运行测试

```bash
npm test
```

## 目录说明

- `migrations/postgres/001_init.sql`：PostgreSQL 权威事务、签发凭证、证明、供应商防重、核销账本及示例表迁移
- `migrations/sqlite/001_init.sql`：镜像 SQLite 迁移（本地开发与自动化测试使用）
- `redis/rate_limit.lua`：Redis 单键原子固定窗口计数与 TTL 脚本（Cluster 安全）
- `src/shared/`：错误码、CSPRNG/SHA-256/HMAC/常量时间比较、严格校验、HTTP/CSP/脱敏日志、配置与生产防误配校验
- `src/verifier/`：核心状态机、可解释风控策略、Turnstile 适配器、SQLite/PostgreSQL 存储、SQLite/Redis 限流、运行时装配（`runtime.ts`）、iframe 资源与 HTTP 服务
- `src/sdk/`：原生 ES Module 浏览器 SDK 及 `.d.ts` 类型声明
- `src/widget-demo/`：**默认开发演示**，最小匿名业务后端与“开始验证”首页（无注册/邮箱/收件箱）
- `src/demo-app/`：**仅限显式启动的旧版开发示例**（邮箱注册、开发邮件收件箱；禁用时显式报错拒绝静默丢信）
- `tests/`：单元、契约、端到端并发、独立组件演示、运行时装配与 SDK 协议测试

## 核心接口契约

| 接口 | 调用方与鉴权 | 说明 |
| --- | --- | --- |
| `POST /v1/transactions` | 业务后端（`tx:create`） | 创建并绑定站点、动作、`sessionRef`、`operationId`、`targetRef`、`embedOrigin`；重开同一未核销操作时原子作废旧事务及旧凭证 |
| `POST /v1/transactions/status` | 验证组件（同源 + `transactionToken`） | 查询状态与允许方式；永不返回 `verificationToken` |
| `POST /v1/transactions/complete` | 验证组件（同源 + `transactionToken`） | 提交 `continue` / `provider` / `claim`；原子签发单次凭证 |
| `POST /v1/transactions/pending-email` | 业务后端（`tx:attest`） | 邮件发信时将 `step_up_required` 事务转入 `pending_email`（20 分钟待办窗口，辅以支持规格中的异步邮件状态） |
| `POST /v1/transactions/attest` | 业务后端（`tx:attest`） | 提交邮件确认结果（按 `evidenceId` 幂等）；完成后重置 5 分钟领取窗口并转为 `ready` |
| `POST /v1/verify` | 业务后端（`tx:verify`） | 在单事务中校验全部绑定并原子写入核销账本；同操作同绑定在 15 分钟重试窗口内返回原成功结果（优先于 2 分钟凭证 TTL） |

## 嵌入示例

```js
import { mountHumanCheck } from 'https://verify.example.com/sdk/human-check.js';

const instance = mountHumanCheck(document.getElementById('widget-slot'), {
  siteId: 'your-site-id',
  action: 'verify_action',
  verifierOrigin: 'https://verify.example.com',
  fallbackUrl: '/recover?operationId=' + encodeURIComponent(operationId),
  transactionToken,
  initialState: state,
  expiresAt,
  allowedMethods,
  onSuccess({ verificationToken }) {
    // 仅保存到内存并随表单提交给业务后端，切勿把此回调当作最终授权。
  },
  onExpired() {
    // 保留表单并允许用户重开事务。
  },
  onError(err) {
    // 展示稳定提示与同站恢复入口。
  },
  onRequestEmail() {
    // 调业务后端站内接口（校验会话/CSRF/发信限额）。
  },
  onRestartRequest() {
    // 使用当前操作或新操作重新发起事务。
  },
});

// 页面卸载时务必清理监听器与定时器
// instance.destroy();
```

## 数据库迁移与生产启动

1. 在生产环境安装驱动依赖：`npm install pg ioredis`（本地开发零依赖默认走 SQLite，无需安装）。
2. 在 PostgreSQL 执行 `migrations/postgres/001_init.sql`。
3. 配置环境变量并通过正常入口启动验证服务（**无需修改源代码**）。当 `APP_ENV=production` 时，入口默认并强制要求：
   - `VERIFIER_MODE=strict`、`ALLOW_EMAIL_STEPUP=false`
   - `TURNSTILE_ENABLED=true`、非测试的正式 `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` 及批准端点 `https://challenges.cloudflare.com/turnstile/v0/siteverify`
   - `VERIFIER_STORAGE_BACKEND=postgres` 与 `VERIFIER_RATE_LIMITER_BACKEND=redis`、`DATABASE_URL`、`REDIS_URL` 及高熵密钥
   - 缺少任意配置、尝试使用测试密钥、非批准端点、`sqlite`、`dev-flow-demo` / `demo-*` 或非法 `TURNSTILE_TIMEOUT_MS`（须为 `500..60000` 正整数）时都会拒绝启动并以非零状态退出。
   - **TLS 终止说明**：`src/verifier/main.ts` 进程内部监听明文 HTTP，生产环境必须部署在 HTTPS 反向代理或入口网关之后，由反向代理负责 TLS 终止（HTTPS）、HSTS 并正确转发客户端 IP（同时配置 `TRUSTED_PROXY_IPS`）。

```bash
APP_ENV=production \
VERIFIER_MODE=strict \
VERIFIER_HOST=127.0.0.1 \
VERIFIER_PORT=4200 \
VERIFIER_ORIGIN=https://verify.example.com \
DEMO_ORIGIN=https://app.example.com \
DEMO_SITE_ID=your-site-id \
DEMO_ACTION=verify_action \
ALLOW_EMAIL_STEPUP=false \
TURNSTILE_ENABLED=true \
TURNSTILE_SITE_KEY="prod-site-key-for-verify.example.com" \
TURNSTILE_SECRET_KEY="prod-secret-key" \
TURNSTILE_VERIFY_URL="https://challenges.cloudflare.com/turnstile/v0/siteverify" \
TURNSTILE_TIMEOUT_MS=4000 \
VERIFIER_STORAGE_BACKEND=postgres \
VERIFIER_RATE_LIMITER_BACKEND=redis \
DATABASE_URL="postgres://user:pass@pg-host:5432/human_check" \
REDIS_URL="rediss://redis-host:6379/0" \
REDIS_KEY_PREFIX="hc:rl:" \
POLICY_PROFILE=balanced \
POLICY_VERSION=v1-prod \
VERIFIER_API_KEYS_JSON='[{"keyId":"k-create-1","siteId":"your-site-id","secret":"replace-with-at-least-24-random-chars-1","scopes":["tx:create"],"active":true},{"keyId":"k-attest-1","siteId":"your-site-id","secret":"replace-with-at-least-24-random-chars-2","scopes":["tx:attest"],"active":true},{"keyId":"k-verify-1","siteId":"your-site-id","secret":"replace-with-at-least-24-random-chars-3","scopes":["tx:verify"],"active":true}]' \
npm run start:verifier
```

- `npm start`（`src/scripts/start-all.ts`）与 `npm run start:demo`（`src/demo-app/main.ts`）**仅限本地开发演示**（只包含开发收件箱邮件投递器，无生产 SMTP）；当 `APP_ENV=production` 或 `DEMO_ENABLE_DEV_MAILBOX=false` 时直接拒绝启动，防止静默丢信。
- 若从旧流程模式切换至严格模式（`strict`）：
  1. 停止所有旧版流程入口（`start-flow-demo` / `start-legacy-email` / 旧版无 `provider` 强制校验的实例）。
  2. 以 `APP_ENV=production` 与 `VERIFIER_MODE=strict` 启动新版验证服务。核销接口（`/v1/verify`）已在单事务内强制要求 `hc_attestations` 存在 `(transaction_id, method='provider')` 记录，旧模式签发的未核销凭证及旧账本重试会直接返回 `422 VERIFICATION_REJECTED`。
  3. 如需同时在库内主动标记旧未核销凭证失效，可执行：
     `UPDATE hc_issued_credentials c SET revoked = TRUE, revoked_reason = 'strict_cutover' WHERE c.redeemed_at_ms IS NULL AND c.revoked = FALSE AND NOT EXISTS (SELECT 1 FROM hc_attestations a WHERE a.transaction_id = c.transaction_id AND a.method = 'provider');`
- 启用 Turnstile 时须在产品隐私政策中向用户披露向第三方传输 IP/浏览器信息的事实；`strict` 模式下不启用邮件替代路径（邮件仅保留在显式 `npm run start:legacy-email` 旧示例中）。
- 若独立验证域名易被企业代理或广告拦截器屏蔽，可在业务主域名下通过反向代理或受信任同站子域提供验证服务，同时保持 `frame-ancestors` 与后端核销逻辑不变。

## 开发环境与生产环境安全配置差异

| 配置项 | 开发/演示默认 | 生产环境要求 |
| --- | --- | --- |
| `APP_ENV` | `development` | `production`（自动开启强制检查） |
| 验证服务存储与限流 | `sqlite` + `sqlite`（零依赖本地运行） | 强制 `VERIFIER_STORAGE_BACKEND=postgres` + `VERIFIER_RATE_LIMITER_BACKEND=redis`（需 `DATABASE_URL`、`REDIS_URL` 及 `pg`/`ioredis`） |
| 协议与来源 | `http://localhost:4100` / `http://127.0.0.1:4200` | 仅允许 `https://` 精确来源 |
| Cookie | `HttpOnly; SameSite=Lax` | 必须包含 `Secure; HttpOnly; SameSite=Lax` |
| 服务凭据 | 示例固定值（按 `tx:create`/`tx:attest`/`tx:verify` 拆分） | 必须通过 `VERIFIER_API_KEYS_JSON` 注入 >=24 字节高熵独立密钥并支持双活轮换 |
| HMAC 密钥 | 开发默认值 | 必须使用独立高熵密钥，与服务凭据分离 |
| `POLICY_PROFILE` | 允许 `balanced` / `demo-*` | 禁止 `demo-*` 配置，仅允许生产策略 |
| 注册示例与开发收件箱 | `DEMO_ENABLE_DEV_MAILBOX=true`（仅开发示例） | `demo-app` 与 `start-all.ts` 禁止在 `APP_ENV=production` 启动；`DevMailboxMailer` 禁用时显式报错 |
| `TRUSTED_PROXY_IPS` | 空（忽略 `X-Forwarded-For`） | 仅填写可信反代 IP，避免伪造客户端 IP |
| `VERIFIER_MODE` | 默认 `strict`（无密钥显示「验证尚未配置」并禁用）；显式 `npm run start:flow-demo` 使用 `dev-flow-demo` | 强制 `strict`（禁止 `dev-flow-demo`） |
| `TURNSTILE_*` | 缺密钥时禁用开始按钮并拒绝签发（`503`） | 强制开启且拒绝 Cloudflare 测试密钥及非批准 Siteverify 端点 |
| 日志 | 仅请求关联 ID、路径、状态、粗粒度原因、耗时 | 同样禁止记录明文邮箱、明文事务凭据、明文通过凭证或邮件确认 token |

## 待试点核实事项

- **真实浏览器与无障碍手测**：本地环境未安装 Chromium/Playwright 及读屏工具，须在试点前覆盖 VoiceOver（iOS/macOS）、TalkBack（Android）、NVDA（Windows）、纯键盘、200%/400% 缩放及高对比度模式。
- **PostgreSQL / Redis 实连联调**：须在预发布环境连接真实 PostgreSQL（含主从故障切换演练）和 Redis Cluster 执行并发与降级测试。
- **Turnstile 真实凭据联调**：当前自动化测试仅注入模拟 `fetch` 验证校验契约、UUID `idempotency_key` 与 `redirect: 'error'`；上线前需使用绑定验证组件域名的正式凭据完成浏览器端到端联调（`hostname`/`action`/`cdata`）。
- **真人基线与自动化防护指标**：95% 真人完成率、10 秒中位数及每类批量滥用下降 >=90% 均须在授权预发布/试点环境配合真实样本量与混合流量测定，并按业务承受能力设定绝对上限。
