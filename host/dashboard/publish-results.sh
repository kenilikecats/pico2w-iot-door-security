#!/usr/bin/env bash
# publish-results.sh — 把 v0/v1 對照結果發佈到儀表板的 lab/results/<測試項>/<版本>
#
# 以 retained 訊息發佈：儀表板任何時候連上都會收到最新結果。
# retained 每個主題只保留最後一則，故 v0 與 v1 發到不同子主題（.../v0、.../v1）。
# 儀表板訂閱 lab/results/#，以 payload 的 test + version 分欄保存，與主題階層無關。
# 僅發佈實際量測到的項目（來源：實驗紀錄 11/21 v0 基準與 v1 驗證、11/22 OTA 與韌體傾印、11/23 金鑰加密存放與開機驗簽）。
# result：vulnerable（可利用）| blocked（已阻擋）| partial（部分阻擋，有已知繞過方式）
#
# 用法（在 Kali）：publish-results.sh         發佈
#                 publish-results.sh clear   清除
#
# 以 operator 憑證走 8883 mTLS 發佈（lab/results 自 12/7 修補起只允許 8883 憑證身分寫入，
# 避免匿名偽造儀表板結果）。PKI 預設 ~/pki。
set -euo pipefail
HOST="${BROKER:-localhost}"; PORT="${PORT:-8883}"
PKI="${PKI:-$HOME/pki}"
TLS=(--cafile "$PKI/ca.crt" --cert "$PKI/operator.crt" --key "$PKI/operator.key")
TESTS="eavesdrop replay rogue-client weak-secret rate-limit input unsigned-ota downgrade secure-boot access-lock trustzone"

if [ "${1:-}" = "clear" ]; then
  for t in $TESTS; do for v in v0 v1; do
    mosquitto_pub -h "$HOST" -p "$PORT" "${TLS[@]}" -r -t "lab/results/$t/$v" -m ""
  done; done
  echo "已清除 lab/results"
  exit 0
fi

# r <測試項> <版本> <vulnerable|blocked> <rate 0..1 或 -> <n 或 -> <說明>
r() {
  local j="{\"test\":\"$1\",\"version\":\"$2\",\"result\":\"$3\""
  [ "$4" != "-" ] && j="$j,\"rate\":$4"
  [ "$5" != "-" ] && j="$j,\"n\":$5"
  j="$j,\"detail\":\"$6\"}"
  mosquitto_pub -h "$HOST" -p "$PORT" "${TLS[@]}" -r -t "lab/results/$1/$2" -m "$j"
}

#   測試項        版本 結果        rate n   說明
r eavesdrop    v0 vulnerable 1    -   "1883 明文；擷取到 unlock 0000，密碼外洩（126 筆明文）"
r eavesdrop    v1 blocked    0    -   "mTLS TLS1.2；8883 封包 331 筆，unlock 明文 0 次"
r replay       v0 vulnerable 1    -   "無新鮮度；重送同一指令再次開鎖"
r replay       v1 blocked    0    -   "HMAC+遞增計數器；重送被拒 (replay)"
r rogue-client v0 vulnerable 1    -   "允許匿名；無憑證即可發佈開鎖"
r rogue-client v1 blocked    0    -   "mTLS 雙向驗證；無/非本CA憑證握手即失敗"
r weak-secret  v0 vulnerable 1    -   "寫死弱密碼 0000"
r weak-secret  v1 blocked    0    -   "32B 隨機金鑰；錯誤金鑰 bad HMAC 拒絕"
r rate-limit   v0 vulnerable 1    20  "無次數限制；20 次嘗試 7.3 秒全程無鎖定"
r rate-limit   v1 blocked    0    5   "5 次失敗觸發鎖定並告警；持有金鑰的合法指令不受鎖定影響（修補鎖定 DoS）"
r input        v0 vulnerable 1    -   "無格式/長度驗證，接受任意明文指令"
r input        v1 blocked    0    709 "實機 Fuzz 709 案例（含 64KB、二進位、突變）全拒絕，0 開鎖 0 重開；單元測試 36/36"
r unsigned-ota  v0 vulnerable 1    -   "不驗簽：接受未簽章映像（植入成功）"
r unsigned-ota  v1 blocked    0    -   "ECDSA 驗簽：未簽章映像 bad signature 拒絕"
r downgrade     v0 vulnerable 1    -   "無防降級：接受舊版回滾"
r downgrade     v1 blocked    0    -   "版本須遞增：舊版 downgrade 拒絕"
r secure-boot  v0 vulnerable 1    -   "無開機驗簽：竄改 1 byte 的映像照常執行"
r secure-boot  v1 partial    -    -   "stage-2 loader ECDSA 驗簽：竄改/偽簽/未簽章皆拒絕；但 BOOTSEL 可覆寫 loader（等效極限）"
r access-lock  v0 vulnerable 1    -   "picotool save 傾印 4MB：WiFi 帳密、門鎖密碼明文，另有舊專案資料殘留"
r access-lock  v1 partial    -    -   "金鑰 AES 加密綁晶片：dump 明文 0 處；但 dump+USB 序號可解密（等效極限）"
r trustzone    v0 vulnerable 1    -   "無 TrustZone 隔離；金鑰與一般程式同空間，傾印見明文"
r trustzone    v1 blocked    0    -   "v1 實機：Non-secure 任意讀取金鑰 → SecureFault(AUVIOL, SFAR=金鑰位址)，值未外洩；重開後自動恢復"

echo "已發佈 lab/results（四層 v0/v1 對照，共 22 筆）"
