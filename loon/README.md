# 建行生活 风控上报屏蔽 · Loon 模块

不越狱、不改包、不加第二层隧道。用 Loon 的两件事：

| 通道 | 处理 | 手段 |
|---|---|---|
| `dvfp.ftss.ccb.com`（威胁等级 / 指纹直连上报） | 整域 REJECT | `[Rule]` 域名规则，不走 MITM |
| `touch.ccb.com/po`（埋点里的 `app_risk_result`） | 解 gzip+base64，删条目再发 | `[Script]` http-request 改写 body |

## 为什么这样就够

建行生活判 004「环境异常」的服务端依据，只有 everisk SDK 的本地自检结果，它只有这两条出口。本地判定改不了（不越狱），但**判定结果传不出去 = 服务端无从判定**。

`app_risk_result` 的 `element_content` 里是明文 JSON：

```json
{"root":{"credibility":"0"},"vpnProxy":{"credibility":"1","credibility_reason":"..."},
 "httpProxy":{"credibility":"0"},"frida":{"credibility":"0"},"riskFrame":{"credibility":"0"}}
```

`vpnProxy.credibility=1` 就是 004 的来源。删掉这条上报，服务端拿到的只是「没有风险自检数据」。

## 文件

```
loon/CCBRiskShield.plugin   插件本体（Rule + Script + MITM）
loon/ccb_po_scrub.js        埋点裁剪脚本（主）
loon/ccb_ftss_fake.js       风控上报伪 200 脚本（备选，REJECT 引起网络异常时换用）
serve.sh                    手机本机起 HTTP 服务，供 Loon 拉插件
verify/decode_risk.py       抓包解码，验证是否还漏报
```

## 安装

### 方式一：在线安装（推荐）

Loon → 配置 → 插件 → 右上角 `+` → 填：

```
https://gh-proxy.com/https://raw.githubusercontent.com/kwypn/ccb-risk-shield/main/loon/CCBRiskShield.plugin
```

备用加速前缀（把上面地址的 `https://gh-proxy.com/` 换成它）：

```
https://ghfast.top/https://raw.githubusercontent.com/kwypn/ccb-risk-shield/main/loon/CCBRiskShield.plugin
```

> `raw.githubusercontent.com` 和 `gist.githubusercontent.com` 在国内容易被墙，直接用会拉不到脚本。
> 上面的镜像前缀能正常返回（实测 200）。

装完在插件详情页确认 `ccb_po_scrub.js` 有大小（约 8.6 KB）。显示 0 或报错，说明相对路径没解析到，改用方式二。

### 方式二：本机 HTTP 服务

```bash
cd /var/minis/workspace/ccb-risk-bypass && sh serve.sh
# 输出形如: http://192.168.x.x:8712/CCBRiskShield.plugin
```

Loon 里填这个局域网地址安装即可。

### 之后

1. Loon → 设置 → MITM → 打开「MITM 协议」→ 生成/安装证书 → 去 iOS 设置里「关于本机 → 证书信任设置」把 Loon 的根证书打开
2. 确认 MITM 主机名列表里有 `touch.ccb.com`（插件用 `%APPEND%` 自动追加）
3. Loon → 全局路由 → 确保「绕过本地网络」开着

> Loon 里 `script-path` 用相对路径时，会从插件所在的同一 base URL 拉脚本，所以三个文件必须放在同一目录。

## 验证

### 1. 看 Loon 日志
Loon → 日志，搜 `[CCB-RISK]`，冷启动建行生活后应出现：

```
[CCB-RISK] 删除 data 条目 1/12
[CCB-RISK] 已剔除 1 条风控埋点，长度 48213 -> 47120
```

若出现 `gzip 无法解压（$utils.ungzip 缺失）`，说明当前 Loon 版本没暴露解压能力，脚本会自动走 `fallback='drop'`（整条丢弃）。想改成放行，编辑 `ccb_po_scrub.js` 顶部：

```js
const CFG = {
    fallback: 'drop',   // 改 'pass' 则只记日志不动请求
};
```

### 2. 抓包复核
Loon 开「抓包」跑一遍 app，导出 HAR，然后：

```bash
python3 /var/minis/workspace/ccb-risk-bypass/verify/decode_risk.py 导出的.har
```

期望：
- ① `app_risk_result` 段落输出 `(未找到…)`
- ② dvfp 时间线为空，或全部是连接失败

如果还能解出 `vpnProxy.credibility=1`，说明该请求没被模块命中 —— 检查 HAR 里这条请求的完整 URL，补进 `[Script]` 的正则或 `[Rule]` 的域名。

### 3. 业务复核
冷启动 app → 进首页 /「我的」/ 登录 → 不再弹 004，业务接口正常。

## 已知边界

1. **Loon 自己就是隧道**：utun 一定存在，SDK 本地算出来的 `vpnProxy` 很可能仍是 1。本方案不纠正本地判定，只断上报。所以「Loon 里看到的仍是 1」是正常的，别拿这个判断失败。
2. **证书 pinning**：建行生活对埋点域做 pinning 的概率不高，但如果 `touch.ccb.com` 的 MITM 一直失败（Loon 日志报 TLS 错误），就退到 A 方案：只保留 `[Rule]` 的两条 REJECT，`[Script]` 段整段注释掉。A 方案能挡掉 dvfp 的威胁等级，`/po` 里的明细会漏，但多数情况已足够。
3. **本地自检直接阻断业务**：极少数版本会在本地判定命中时**不发请求直接弹窗**。这种情况 Loon 层无解（请求根本没出门），只能靠越狱层 hook。真遇到再上 tweak。
4. **QUIC / UDP 443**：Loon 对 QUIC 的处理是阻断并回落 TCP，一般不影响。
5. **别开全局代理指向 PC**：本方案不需要任何外部节点，纯本机 Loon 规则。

## 回滚

Loon → 插件 → 长按 `建行生活 风控上报屏蔽` → 删除。立即恢复原始行为，无残留。
