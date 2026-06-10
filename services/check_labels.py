import pandas as pd

df = pd.read_csv(
    "datasets/training/merged_ton_iot.csv"
)

print("Label Values:")
print(df["label"].value_counts())

print("\nType Values:")
print(df["type"].value_counts())