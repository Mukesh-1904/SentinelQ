import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score

df = pd.read_csv(
    "datasets/training/cleaned_ton_iot.csv"
)

target = "label"

X = df.drop(target, axis=1)
y = df[target]

for col in X.columns:
    X[col] = X[col].astype(str)

    le = LabelEncoder()

    X[col] = le.fit_transform(
        X[col]
    )

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

model = XGBClassifier(
    n_estimators=100,
    max_depth=6,
    learning_rate=0.1
)

model.fit(X_train, y_train)

pred = model.predict(X_test)

acc = accuracy_score(
    y_test,
    pred
)

print("Accuracy:", acc)

joblib.dump(
    model,
    "models/xgboost_model.pkl"
)

print("Model Saved")