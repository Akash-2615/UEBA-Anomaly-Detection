import pandas as pd
from sklearn.ensemble import IsolationForest
import pickle
import os

MODEL_FILE = "baseline_model.pkl"
HISTORICAL_DATA = "historical_logs.csv"

def train_model():
    if not os.path.exists(HISTORICAL_DATA):
        print(f"Error: {HISTORICAL_DATA} not found. Run 'python log_generator.py history' first.")
        return

    print("Loading historical data...")
    df = pd.read_csv(HISTORICAL_DATA)
    
    # We only use numerical features for the baseline
    # Drop categorical columns and the 'is_anomaly' label (since it's an unsupervised baseline)
    features = ['files_accessed', 'cpu_usage', 'network_tx_bytes']
    
    # Also encode login_status as a numerical feature: success=1, failed=0
    df['login_status_num'] = df['login_status'].apply(lambda x: 1 if x == 'success' else 0)
    features.append('login_status_num')
    
    X = df[features]
    
    print(f"Training Isolation Forest model on {len(X)} records...")
    # contamination represents the proportion of outliers in the data set
    # We assume historical data is mostly clean, maybe 1% outliers naturally occur
    model = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
    model.fit(X)
    
    with open(MODEL_FILE, 'wb') as f:
        pickle.dump(model, f)
        
    print(f"Model trained and saved to {MODEL_FILE}")

if __name__ == "__main__":
    train_model()
