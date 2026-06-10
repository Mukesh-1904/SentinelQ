import pandas as pd

df = pd.read_csv(
    "datasets/training/merged_ton_iot.csv"
)

drop_cols = [
    "src_ip",
    "dst_ip",
    "dns_query",
    "ssl_subject",
    "ssl_issuer",
    "http_uri",
    "http_user_agent",
    "source_file",
    "type"
]

for col in drop_cols:
    if col in df.columns:
        df.drop(col, axis=1, inplace=True)

df.fillna(0, inplace=True)

df.to_csv(
    "datasets/training/cleaned_ton_iot.csv",
    index=False
)

print(df.shape)
print("Dataset Cleaned")