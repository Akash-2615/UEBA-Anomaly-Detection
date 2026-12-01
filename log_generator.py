import csv
import time
import random
import datetime
import os

# Configuration
USERS = [f"U{1000+i}" for i in range(20)]
OUTPUT_FILE_HISTORICAL = "historical_logs.csv"
OUTPUT_FILE_LIVE = "live_logs.csv"
HEADERS = ["timestamp", "user_id", "login_status", "files_accessed", "cpu_usage", "network_tx_bytes", "is_anomaly"]

def generate_normal_event(timestamp=None):
    if not timestamp:
        timestamp = datetime.datetime.now()
    
    user = random.choice(USERS)
    login_status = "success" if random.random() > 0.05 else "failed" # 5% normal failure rate
    files_accessed = random.randint(0, 50)
    cpu_usage = random.uniform(5.0, 45.0)
    network_tx = random.randint(100, 5000)
    
    return [timestamp.isoformat(), user, login_status, files_accessed, cpu_usage, network_tx, False]

def generate_anomaly_event(timestamp=None, anomaly_type=None):
    if not timestamp:
        timestamp = datetime.datetime.now()
        
    user = random.choice(USERS)
    types = ["brute_force", "data_exfiltration", "resource_hijacking"]
    if not anomaly_type:
        anomaly_type = random.choice(types)
        
    if anomaly_type == "brute_force":
        login_status = "failed"
        files_accessed = random.randint(0, 5)
        cpu_usage = random.uniform(5.0, 20.0)
        network_tx = random.randint(50, 200)
    elif anomaly_type == "data_exfiltration":
        login_status = "success"
        files_accessed = random.randint(500, 2000) # Unusually high
        cpu_usage = random.uniform(30.0, 60.0)
        network_tx = random.randint(100000, 5000000) # Massive transfer
    elif anomaly_type == "resource_hijacking":
        login_status = "success"
        files_accessed = random.randint(0, 10)
        cpu_usage = random.uniform(90.0, 100.0) # High CPU
        network_tx = random.randint(1000, 5000)
        
    return [timestamp.isoformat(), user, login_status, files_accessed, cpu_usage, network_tx, True]

def create_historical_dataset(num_records=5000):
    print(f"Generating {num_records} historical normal records...")
    start_time = datetime.datetime.now() - datetime.timedelta(days=7)
    
    with open(OUTPUT_FILE_HISTORICAL, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(HEADERS)
        for i in range(num_records):
            current_time = start_time + datetime.timedelta(minutes=i)
            writer.writerow(generate_normal_event(current_time))
    print(f"Historical dataset saved to {OUTPUT_FILE_HISTORICAL}")

def stream_live_logs(interval_seconds=1, anomaly_probability=0.05):
    print(f"Streaming live logs to {OUTPUT_FILE_LIVE}...")
    
    # Initialize file with headers if it doesn't exist or if we want to overwrite
    with open(OUTPUT_FILE_LIVE, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(HEADERS)
        
    try:
        while True:
            # Generate burst of events
            num_events = random.randint(1, 5)
            
            with open(OUTPUT_FILE_LIVE, 'a', newline='') as f:
                writer = csv.writer(f)
                for _ in range(num_events):
                    is_anom = random.random() < anomaly_probability
                    if is_anom:
                        # For brute force, generate a quick burst of failures
                        if random.random() < 0.3:
                            user = random.choice(USERS)
                            for _ in range(random.randint(5, 15)):
                                ts = datetime.datetime.now()
                                writer.writerow([ts.isoformat(), user, "failed", 0, random.uniform(5,15), random.randint(50, 100), True])
                        else:
                            writer.writerow(generate_anomaly_event())
                    else:
                        writer.writerow(generate_normal_event())
                        
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("Live streaming stopped.")

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "history":
        create_historical_dataset()
    elif len(sys.argv) > 1 and sys.argv[1] == "stream":
        stream_live_logs()
    else:
        print("Usage: python log_generator.py [history|stream]")
