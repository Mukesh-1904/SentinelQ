import os
import joblib
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder
from config import MODEL_PATH

# Global model and preprocessor cache
model = None
encoders = {}
feature_columns = []
default_values = {}

def init_inference_service():
    global model, encoders, feature_columns, default_values
    
    # Load XGBoost model
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model file not found at {MODEL_PATH}")
    
    print(f"[Inference] Loading model from {MODEL_PATH}...")
    model = joblib.load(MODEL_PATH)
    
    # Load dataset to fit LabelEncoders (to match training transformation)
    dataset_path = "datasets/training/cleaned_ton_iot.csv"
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"Cleaned training dataset not found at {dataset_path}")
    
    print(f"[Inference] Fitting LabelEncoders from {dataset_path}...")
    # Load only headers and sample data to optimize startup time, or read the whole if needed.
    # Since we need unique values, let's load the column values.
    # To prevent huge memory footprint, we can read in chunks or read the unique categories.
    df = pd.read_csv(dataset_path)
    
    if "label" in df.columns:
        df = df.drop("label", axis=1)
        
    feature_columns = df.columns.tolist()
    
    for col in feature_columns:
        # Get unique values as strings
        unique_vals = df[col].astype(str).unique()
        
        # Fit LabelEncoder
        le = LabelEncoder()
        le.fit(unique_vals)
        encoders[col] = le
        
        # Find the most common value to use as default/fallback
        mode_val = df[col].mode()
        default_values[col] = str(mode_val[0]) if not mode_val.empty else "0"
        
    print(f"[Inference] Loaded {len(feature_columns)} features and fitted encoders successfully.")

def preprocess_and_predict(raw_data: dict):
    global model, encoders, feature_columns, default_values
    
    if model is None:
        init_inference_service()
        
    # Build single-row dataframe in the exact same order as training
    processed_row = {}
    
    for col in feature_columns:
        # Get input value, fallback to default if not present
        val = raw_data.get(col)
        if val is None:
            val = default_values[col]
        
        val_str = str(val)
        
        # Safe encoding (handle unseen labels by defaulting to the first seen category or mode)
        le = encoders[col]
        if val_str in le.classes_:
            encoded_val = int(le.transform([val_str])[0])
        else:
            # Fallback to default value or first class
            fallback = default_values[col]
            if fallback in le.classes_:
                encoded_val = int(le.transform([fallback])[0])
            else:
                encoded_val = int(le.transform([le.classes_[0]])[0])
                
        processed_row[col] = encoded_val
        
    df_predict = pd.DataFrame([processed_row])
    
    # Run prediction
    prediction = int(model.predict(df_predict)[0])
    probabilities = model.predict_proba(df_predict)[0].tolist()
    
    return {
        "prediction": prediction,
        "probability_normal": probabilities[0],
        "probability_attack": probabilities[1],
        "features": processed_row
    }
