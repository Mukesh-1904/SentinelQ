import pandas as pd
from pathlib import Path

files = [
    "C:/Users/mukes/Desktop/SentinilQ/datasets/ton_iot/Train_Test_datasets/Train_Test_Network_dataset/train_test_network.csv",
    "C:/Users/mukes/Desktop/SentinilQ/datasets/ton_iot/Train_Test_datasets/Train_Test_Windows_7_dataset/Train_Test_Windows_7.csv",
    "C:/Users/mukes/Desktop/SentinilQ/datasets/ton_iot/Train_Test_datasets/Train_Test_Windows_10_dataset/Train_Test_Windows_10.csv",
    "C:/Users/mukes/Desktop/SentinilQ/datasets/ton_iot/Train_Test_datasets/Train_test_linux_disk_dataset/Train_test_linux_disk.csv",
    "C:/Users/mukes/Desktop/SentinilQ/datasets/ton_iot/Train_Test_datasets/Train_test_linux_memory_dataset/Train_test_linux_memory.csv",
    "C:/Users/mukes/Desktop/SentinilQ/datasets/ton_iot/Train_Test_datasets/Train_Test_Linux_process_dataset/Train_Test_Linux_process.csv"
]

dfs = []

for file in files:
    try:
        df = pd.read_csv(file)
        df["source_file"] = Path(file).name
        dfs.append(df)
        print(f"Loaded: {file}")
    except Exception as e:
        print(f"Error: {file}", e)

merged = pd.concat(dfs, ignore_index=True)

print("Total Records:", len(merged))

merged.to_csv(
    "datasets/training/merged_ton_iot.csv",
    index=False
)

print("Saved merged_ton_iot.csv")