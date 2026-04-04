from zapv2 import ZAPv2

# --- 替换成你自己的 API Key ---
apikey = 'c1qiddh2u7jv8omqepdoqo8m47'

# ZAP 默认的代理地址
zap = ZAPv2(apikey=apikey, proxies={'http': 'http://127.0.0.1:8080', 'https': 'https://127.0.0.1:8080'})

try:
    version = zap.core.version
    print(f"--- 成功连接到 ZAP！ ---")
    print(f"ZAP 版本号: {version}")
    print("--------------------------")

except Exception as e:
    print(f"!!! 连接 ZAP 失败 !!!")
    print(f"请检查：1. ZAP 是否已启动？ 2. API Key 是否正确？")