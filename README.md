# 赛事证明、第一手收件与保留索引

这些资料来自本地演练。身份、密钥、组织、证件、业务编号和收件内容均为合成。时间是同一演练起点后的整数秒。

使用 Node.js 22.23.4，运行 `npm test` 校验资料、签名和本地来源接口。运行 `npm start` 在 127.0.0.1:4100 提供只读资料接口，端口可由 `PORT` 调整。整个资料服务只需要 Node.js 自带模块。

`GET /healthz` 在资料和公钥加载完成、服务可接收请求时返回 HTTP 200，响应的 `status` 为 `ready`。

`GET /catalog` 返回基础资料。 `GET /events` 返回按到达顺序列出的来源消息，可用 `at` 查询截至指定到达时刻的资料。消息包含 `arrived_at`、来源 `issuer`、类型 `kind`、消息编号 `id`、事实对象 `claims` 及对应的签名封装 `proof`。外部消息编号只在同一来源内使用。时间字段为来源声明，消息到达时刻和其所述业务时刻分别保留。公开测试密钥在 `data/keys.json`。签名封装采用 Ed25519 Compact JWS，头中的 `kid` 指向对应来源公钥，载荷与消息事实及来源关联；它证明该合成消息来源，交付端仍可自行提供真实结果。

accounts 分别列账号、人员引用和目的。proof_index 是测试环境中的签发登记，依次为证明、比赛、申请账户、对外回执号及有效时窗。验证请求使用 proof、event、receipt、issuer、有效时窗的签名声明，不携带申请账户。received 是独立送达方的声明，signed_at 属签发域，received_at 属送达域。record_holds 是可核实的合规案号、限定证明、保留时窗和许可用途。

`data/signed-samples.json` 含赛事方的参赛证明和独立收件方的送达声明，外部凭据不包含账号索引。

# 注销与验真服务

`npm run erasure` 在 127.0.0.1:4200 启动本地注销与验真服务，端口可由 `PORT` 调整。服务先把 `data/sources.json` 的来源消息作为历史入账，之后继续接收同样格式的签名消息；新站点、新账号和新证明都照同样方式办理。演练时钟以来源消息的到达时刻推进，所有账号、证明与密钥均为合成。

## 来源消息

`POST /events` 接收签名来源消息（`issuer`、`kind`、`id`、`claims`、`proof`，可选 `arrived_at`）。信封、来源签名、载荷一致性和消息编号都会校验，到达时刻不得早于当前演练时刻。`GET /events` 返回入账日志。消息类型：

- `account-opened`：新账号开户（再次报名按新身份办理）。
- `auth-started` / `auth-confirmed` / `login-succeeded`：身份服务的核验与登录。
- `erase-request` / `erase-cancel` / `erase-effective`：注销申请、取消、生效。
- `signing-completed` / `received`：签发回执与送达登记。
- `trust-snapshot`：站点分批公告信任资料（签发方 `league`、送达方 `handoff` 的密钥轮换，批次编号须连续，轮换只追加、旧密钥仍可验历史证明）。
- `hold-ended`：合规案件解除。

## 注销

注销按账号办理：同一人名下的资料保管账号与参赛账号各自独立申请，可随本人选择注销其中一个或两个。`erase-request` 只接受对所指定账号已在 `auth-confirmed` 中重新验明本人的申请（验明在 30 秒演练时窗内且未被其他申请使用）；未生效前可用 `erase-cancel` 取消。申请处理中身份即停止进入门户。`erase-effective` 正式生效后完成身份映射清理（人员引用、会话、账号到证明的关联一并移除），旧凭据、未完成的核验和身份服务晚到的成功登录都不能恢复账号，端点也不再向旧账号补发新的个人证明。受理申请时返回的 `status_token` 供注销人查询进度。

`GET /erasure/{request}?token=` 返回注销人视图：各站是否已停止身份使用、哪些必要事项（送达回执、证据保留）还在核实；视图不含会话、人员引用等任何可据以恢复旧登录的资料。`GET /accounts/{id}` 返回账号状态与被拒的恢复尝试次数。

## 验真

`POST /verify` 提交 `{certificate, delivery?}`（均为 Ed25519 Compact JWS，与 `data/signed-samples.json` 同格式），结论为：

- `已验证`：赛事签名有效、在有效期内、未撤销，且送达已经独立确认（出示送达声明或送达登记在案）。
- `证明失效`：超出有效期、尚未到生效起点或已被撤销（响应附撤销理由）。
- `真伪未明`：签名无法辨认、签发标识不在信任资料内、与签发登记不符，或只有有效赛事签名但送达尚未完成确认。

响应含有效期、签发标识（`kid`）与撤销信息，供主办方按其自身规则核验。验真只凭证明、送达声明、信任批次与签发登记，不依赖恢复原账户，也不在后台重建可查的账号映射；账号已注销时，出示已独立确认送达的证明仍可验到正确的赛事和签发状态。`GET /proofs/{proof}` 供组委会答复证明对应的赛事与签发状态，不含账号资料。

## 信任批次与站点

`GET /trust?station={id}&since={revision}` 供场地验证端分批更新信任资料（追加的签发与送达密钥及公钥、撤销清单、身份停用通知），省略 `since` 时按站点自身记录的批次同步。`POST /admin/stations` 登记新站点（可附站点签名公钥）后照同样方式办理。

## 送达与证明登记

`POST /delivery` 提交独立送达方的送达声明（handoff JWS），登记为送达确认。`POST /admin/proofs` 登记新证明，证明编号与回执号随机生成，与账号、人员无推导关系，验证方无法从新旧证明的主体编号推断它们来自同一账号。`POST /admin/revoke` 按理由撤销证明并发布到信任批次。

## 证据保留

原始签名证据按 30 秒演练时窗清理，派生事实（证明对应的赛事、时窗、回执、送达与撤销状态）长期保留。`POST /admin/holds` 立案后只保留所限定证明的最少核对证据，不因此延长其他记录的保留；`POST /admin/holds/release`（或 `hold-ended` 消息）解除案件后才清理对应授权证据。`GET /evidence`、`GET /holds` 供查看保留情况。

## 合成密钥

`data/keys.json` 是公开密钥目录。`data/synthetic-private-keys.json` 是本演练的合成私钥（identity、account-2、rock、league-key-3、ratified-delivery-2），仅供本地签名演练消息使用；`tools/generate-synthetic-keys.mjs` 是产生它们的一次性脚本，重复运行会使已签名的种子消息失效，请勿再次执行。
