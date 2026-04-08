import pandas as pd
import numpy as np
import sqlite3
import joblib
import os
from sklearn.ensemble import IsolationForest
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import classification_report
from datetime import datetime

DB_PATH    = "cloud_security.db"
MODEL_PATH = "models/"
os.makedirs(MODEL_PATH, exist_ok=True)

def load_data():
    conn = sqlite3.connect(DB_PATH)
    df   = pd.read_sql_query("SELECT * FROM file_events", conn)
    conn.close()
    if df.empty:
        print("[!] No data in DB. Run the dashboard first to generate sample data.")
        return None
    return df

def preprocess(df):
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"]      = df["timestamp"].dt.hour
    df["weekday"]   = df["timestamp"].dt.dayofweek

    le = LabelEncoder()
    df["action_enc"] = le.fit_transform(df["action"].astype(str))
    df["dept_enc"]   = le.fit_transform(df["department"].astype(str))
    joblib.dump(le, MODEL_PATH + "label_encoder.pkl")

    features = ["risk_score", "file_size", "action_enc", "dept_enc", "hour", "weekday"]
    df[features] = df[features].fillna(0)

    scaler = StandardScaler()
    X      = scaler.fit_transform(df[features])
    joblib.dump(scaler, MODEL_PATH + "scaler.pkl")
    return df, X, features

def train_isolation_forest(X):
    print("[*] Training Isolation Forest...")
    iso = IsolationForest(contamination=0.1, n_estimators=200, random_state=42)
    iso.fit(X)
    preds  = iso.predict(X)
    scores = iso.score_samples(X)
    joblib.dump(iso, MODEL_PATH + "isolation_forest.pkl")
    n_anomalies = int((preds == -1).sum())
    print(f"    Anomalies detected : {n_anomalies}")
    print(f"    Anomaly rate       : {n_anomalies/len(preds)*100:.1f}%")
    return preds, scores

def train_dbscan(X):
    print("[*] Running DBSCAN clustering...")
    db    = DBSCAN(eps=0.8, min_samples=5)
    lbls  = db.fit_predict(X)
    noise = int((lbls == -1).sum())
    print(f"    Noise points (anomalies) : {noise}")
    print(f"    Clusters found           : {len(set(lbls)) - (1 if -1 in lbls else 0)}")
    return lbls

def save_results(df, iso_preds, dbscan_labels, scores):
    df["iso_anomaly"]    = (iso_preds == -1).astype(int)
    df["dbscan_anomaly"] = (dbscan_labels == -1).astype(int)
    df["anomaly_score"]  = scores
    df["ensemble"]       = ((df["iso_anomaly"] + df["dbscan_anomaly"]) >= 1).astype(int)
    conn = sqlite3.connect(DB_PATH)
    df.to_sql("ml_results", conn, if_exists="replace", index=False)
    conn.close()
    print(f"[*] Results saved to DB (ml_results table)")
    return df

def main():
    print("=" * 50)
    print("  CloudSecure — ML Anomaly Detector")
    print("=" * 50)
    df = load_data()
    if df is None:
        return
    df, X, features = preprocess(df)
    iso_preds, scores     = train_isolation_forest(X)
    dbscan_labels         = train_dbscan(X)
    result_df             = save_results(df, iso_preds, dbscan_labels, scores)
    print("\n[*] Top anomalous events:")
    top = result_df[result_df["iso_anomaly"]==1].nsmallest(5,"anomaly_score")
    for _, row in top.iterrows():
        print(f"    User: {row['user']} | Action: {row['action']} | Risk: {row['risk_score']:.2f} | Score: {row['anomaly_score']:.3f}")
    print("\n[OK] ML analysis complete. Models saved to ./models/")

if __name__ == "__main__":
    main()
