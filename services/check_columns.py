import pandas as pd

df = pd.read_csv(
    "datasets/training/merged_ton_iot.csv"
)

print(df.columns.tolist())

print("\nShape:")
print(df.shape)

print("\nFirst 5 Rows:")
print(df.head())