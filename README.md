**繁體中文** | [English](README.en.md)

# opcua

給工控設備用的 OPC UA 伺服器與用戶端，純 Go 撰寫。

適合放在控制器或閘道器上：把現場點位以 `ns=2;s=<點位名稱>` 開放給 SCADA、BMS、MES 等上位系統讀寫、訂閱，並提供警報與歷史資料；也能當用戶端去連 PLC 與其他 OPC UA 伺服器。

- **純 Go，不需要 cgo**：`CGO_ENABLED=0` 一行交叉編譯到 Windows amd64、Linux amd64、Linux armv7。
- **安全預設**：伺服器只接受設定過的加密組合，不會被降級成 None；用戶端憑證要經過信任清單；匿名登入預設唯讀。
- **完整的伺服器功能**：讀寫、瀏覽、訂閱（含 deadband、Republish）、方法、事件、警報（Alarms & Conditions）、歷史（Raw、AtTime、Processed、Events）。
- **好用的用戶端**：自動選擇最安全的端點、批次讀取、自動轉型寫入、斷線自動重連。

## 安裝

```
go get github.com/ka1hung/opcua
```

需要 Go 1.23 以上。

## 快速開始

### 伺服器

```go
cert, key, _, _, err := certs.LoadOrCreate("pki/own/cert.der", "pki/own/key.pem",
	certs.Spec{ApplicationURI: "urn:host:app", Hosts: []string{"192.168.1.10"}}, true)
store, err := certs.Open("pki", certs.Options{})

srv := server.New(
	server.Certificate(cert), server.PrivateKey(key),
	server.EndPoint("192.168.1.10", 4840), server.ListenAddress("0.0.0.0:4840"),
	server.EnableSecurity("None", ua.MessageSecurityModeNone),
	server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
	server.EnableAuthMode(ua.UserTokenTypeAnonymous), // 匿名只能讀
	server.EnableAuthMode(ua.UserTokenTypeUserName),
	server.UserNameAuthenticator(func(ctx context.Context, user, pass string) (*server.Identity, error) { ... }),
	server.TrustStore(store),
)

ns := srv.AddNamespace("urn:host:app:points") // 第一個自訂命名空間固定是 ns=2
folder, _ := srv.AddFolder(server.ObjectsFolder, ua.NewStringNodeID(ns, "Points"), "Points")
srv.AddVariable(folder.ID(), server.VariableSpec{
	NodeID: ua.NewStringNodeID(ns, "AHU01_Temp"), BrowseName: "AHU01_Temp",
	DataType: ua.TypeIDDouble, Writable: true, Unit: "°C", EURange: &server.Range{Low: 0, High: 50},
	CanWrite: func(who *server.Identity) bool { return who.UserName == "admin" },
})
srv.OnWrite(func(ctx context.Context, who *server.Identity, node *ua.NodeID, v *ua.Variant) ua.StatusCode { ... })
srv.Start(ctx)

// 現場資料更新時
srv.SetValue(ua.NewStringNodeID(ns, "AHU01_Temp"), 21.5, ua.StatusOK, time.Now())
srv.SetAlarm(server.Alarm{Source: id, Name: "High", Active: true, Severity: 700, Message: "AHU01 溫度過高"})
```

### 用戶端

```go
c, err := client.Dial(ctx, "opc.tcp://plc:4840", client.Options{
	Security: client.Auto(client.MinSign), // 找不到夠安全的端點就回錯誤，不會退回 None
	Auth:     client.UserPass("user", "pw"),
})
results := c.ReadMany(ctx, []string{"ns=2;s=A", "ns=2;s=B"})
err = c.WriteAuto(ctx, "ns=2;s=Setpoint", 23)
sub, _, err := c.Subscribe(ctx, ids, 500*time.Millisecond, func(id string, r client.Result) { ... })
```

用戶端功能和伺服器一一對應：

| 伺服器提供 | 用戶端 |
|---|---|
| 端點與加密 | `client.Endpoints`（連線前列出端點）、`Dial` |
| 讀寫 | `ReadMany`、`WriteAuto`、`Attributes`（資料型別、權限、說明等屬性） |
| 瀏覽 | `Browse`、`Translate`（用路徑找節點） |
| 訂閱 | `Subscribe`、`SubscribeWith`（deadband、佇列、取樣、觸發條件） |
| 方法 | `MethodArguments`、`Call`（參數依方法定義自動轉型） |
| 事件與警報 | `SubscribeEvents`、`Refresh`（補回已作用的警報）、`Acknowledge` |
| 歷史 | `HistoryRaw`、`HistoryAtTime`、`HistoryProcessed`、`HistoryEvents` |
| 伺服器資訊 | `ServerStatus`、`Namespaces` |

```go
events, err := c.SubscribeEvents(ctx, client.ServerObject, time.Second, func(e client.Event) {
	if e.IsCondition() && e.Active && !e.Acked {
		_ = c.Acknowledge(ctx, e, "已處理")
	}
})
_ = events.Refresh(ctx) // 連線前就已作用中的警報也送過來

out, err := c.Call(ctx, "ns=2;s=Plant", "ns=2;s=Plant.Reset", "維修")
avg, err := c.HistoryProcessed(ctx, "ns=2;s=AHU01_Temp", client.Average, start, end, 10*time.Minute)
```

## 加密方式

`server.EnableSecurity` 可以開的加密原則：

| 原則 | 說明 |
|---|---|
| `Aes256_Sha256_RsaPss` | 目前最新、最強，新專案建議用這個 |
| `Aes128_Sha256_RsaOaep` | 較新的原則，強度足夠，比 Aes256 省一點運算 |
| `Basic256Sha256` | 舊系統最常見，相容性最好 |
| `Basic256`、`Basic128Rsa15` | 規範已淘汰（SHA-1），只為了連很舊的設備才開 |
| `None` | 不加密；和其他原則一起開時只能用來查詢端點，不能建立工作階段 |

每個原則都可以搭配 `ua.MessageSecurityModeSign` 或 `ua.MessageSecurityModeSignAndEncrypt`，可以同時開好幾組，讓不同的上位系統各自選：

```go
server.EnableSecurity("Aes256_Sha256_RsaPss", ua.MessageSecurityModeSignAndEncrypt),
server.EnableSecurity("Aes128_Sha256_RsaOaep", ua.MessageSecurityModeSignAndEncrypt),
server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
```

用戶端用 `client.Auto(...)` 會自動選安全等級最高的端點，或用 `client.Explicit("Aes256_Sha256_RsaPss", "SignAndEncrypt")` 指定。

## 大量點位

伺服器的預設上限是每個工作階段 10 個訂閱、每個訂閱 10,000 個點，也就是一條連線最多訂閱 10 萬點。點位更多時用 `server.SetLimits` 調高：

```go
server.SetLimits(server.Limits{
	MaxSubscriptionsPerSession:       20,
	MaxMonitoredItemsPerSubscription: 50000, // 一條連線最多 100 萬點
}),
```

要防止設定錯誤的用戶端把記憶體吃光，可以用 `MaxMonitoredItemsPerSession` 限制單一工作階段、`MaxMonitoredItems` 限制整台伺服器的監控項目總數（預設 0，不限制）；超過的項目會收到 `BadTooManyMonitoredItems`。

用戶端的 `Subscribe` 不限點數，會依伺服器的上限自動分批、自動多開訂閱。

參考數據（24 萬點、所有點每秒更新、用戶端全部訂閱、Aes256 SignAndEncrypt，Linux amd64）：

| | 記憶體（RSS） |
|---|---|
| 伺服器建完 24 萬點、沒有人訂閱 | 約 420 MB |
| 伺服器，24 萬點全部被訂閱 | 650–950 MB，峰值約 1.1 GB |
| 用戶端，訂閱 24 萬點 | 約 130–155 MB |

訂閱 24 萬點約 11 秒完成。放在記憶體較小的閘道器上，請先用 uatester 實測。

## 中斷用戶端連線

帳號被停用時，可以把這個帳號已經連著的工作階段關掉：

```go
for _, s := range srv.Stats().Sessions {
	if s.User == "someone" {
		_ = srv.CloseSession(s.ID)
	}
}
```

`CloseSession` 會刪除工作階段與它的訂閱，用戶端下一個請求會收到 `Bad_SessionIdInvalid`，通常會自動重連。要讓對方連不回來：

- `UserNameAuthenticator` 每次都要查**目前**的帳號狀態（不要用登入時快取的結果），重連時才會被拒絕。
- 如果不希望對方改用匿名連回來讀資料，就不要開 `ua.UserTokenTypeAnonymous`。
- 變數的 `CanRead` / `CanWrite` 也查目前的帳號狀態的話，就算還沒踢掉，訂閱也會立刻停止送值（收到 `BadUserAccessDenied`）。

`srv.SessionOf(ctx)` 可以在寫入、方法、確認警報的回呼裡取得是哪個用戶端在操作。

## 目錄

| 路徑 | 內容 |
|---|---|
| `server/` | 伺服器 |
| `client/` | 高階用戶端（一般程式用這個） |
| `certs/` | 自簽憑證產生、信任清單（trusted / issuers / rejected 目錄） |
| `ua/`、`uasc/`、`uacp/`、`uapolicy/` | 編碼、安全通道、傳輸、加密原則 |
| 根目錄（`opcua`） | 低階用戶端，`client/` 建立在它上面 |
| `cmd/id/`、`cmd/service/`、`cmd/status/`、`schema/` | 從 OPC UA 規範檔產生 `ua/`、`id/` 程式碼（`go generate`） |
| `tests/` | 整合測試與 conformance 測試 |
| `docs/` | 與 gopcua 的差異紀錄、互通測試結果 |

## 測試工具：uatester

[**uatester**](https://github.com/ka1hung/uatester) 是用本套件做的 OPC UA 測試工具，一個模擬伺服器加一個用戶端，可以互相測試，也可以拿來測其他廠牌的產品（UaExpert、SCADA、PLC）。opcua 發布新版後，uatester 會另外手動升級到新版。

| 版本 | 用在哪裡 |
|---|---|
| 桌面版 `uatester`（Windows / macOS / Linux） | 筆電上一個視窗同時操作伺服器與用戶端：點位模擬、手動設值、警報與事件、歷史圖表、憑證信任、連線中的用戶端清單 |
| 命令列版 `uatest`（Windows / macOS / Linux amd64、arm64、armv7） | 沒有螢幕的工控機長時間測試、現場用指令快速診斷，單一執行檔不需安裝 |

**下載**：到 [uatester Releases](https://github.com/ka1hung/uatester/releases) 下載編譯好的檔案；或自己編譯命令列版（需要 Go 1.26 以上）：

```
go install github.com/ka1hung/uatester/cmd/uatest@latest
```

**常用指令**：

```
uatest server    -addr 0.0.0.0:4840 -points 3000 -interval 500ms          # 模擬伺服器
uatest endpoints -ep opc.tcp://192.168.1.10:4840                           # 列出端點與加密方式
uatest browse    -ep opc.tcp://192.168.1.10:4840 -node i=85                # 瀏覽
uatest read      -ep ... -node "ns=2;s=P0000_Temp"                         # 讀值
uatest subscribe -ep ... -node "ns=2;s=P0000_Temp" -interval 500ms         # 訂閱
uatest stress    -ep ... -clients 10 -points 3000 -duration 5m             # 壓力測試
```

加密用 `-security auto` 或 `-security Aes256_Sha256_RsaPss:SignAndEncrypt`，`uatest <指令> -h` 列出所有參數。完整說明見 [uatester 的 README](https://github.com/ka1hung/uatester#readme)。

## 測試

```
go test ./...                                  # 單元測試
go test -tags=integration ./tests/go/...       # 用戶端對本伺服器
go test -tags=conformance ./tests/...          # conformance 測試
scripts/fuzz.sh 1h                             # fuzz，每個目標各跑 1 小時
```

`-race` 需要 C 編譯器（cgo）；Windows 沒有裝的話以 GitHub Actions 的結果為準。

## 文件

- [docs/CHANGES.md](docs/CHANGES.md)：與 gopcua 基準的逐項差異（底層每筆修改都記在這裡，方便日後比對上游的安全修正）
- [docs/interop.md](docs/interop.md)：互通測試結果與 UaExpert 手動檢查清單
- [tests/README.md](tests/README.md)：大型測試的說明與寫法慣例
- [CHANGELOG.md](CHANGELOG.md)：版本紀錄

## 參考專案

這個套件站在兩個開源專案的肩膀上：

- **[gopcua/opcua](https://github.com/gopcua/opcua)**（MIT）：本專案從它的 v0.9.2（commit `b76fd80`）分支出來。編碼、傳輸、安全通道、加密原則與低階用戶端沿用 gopcua，並補強了伺服器端的安全檢查；伺服器則依 OPC UA 規範整個重寫。
- **[awcullen/opcua](https://github.com/awcullen/opcua)**（MIT）：伺服器功能範圍與 API 設計的參考（方法、事件、身分驗證、歷史等）。只參考設計，沒有使用它的程式碼。

本專案獨立維護，不會回饋上游；問題請不要回報到上述兩個專案。

## 授權

MIT，見 [LICENSE](LICENSE) 與 [NOTICE](NOTICE)。沿用自 gopcua 的檔案保留原本的版權聲明。
