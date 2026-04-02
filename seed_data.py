import csv
import random
import time
import os

metrics_file = "process_metrics.csv"
processes = ["chrome.exe", "msedge.exe", "code.exe", "slack.exe", "zoom.exe", "explorer.exe"]

def generate_dummy_data(num_samples=200):
    header = ['timestamp', 'hour', 'day_of_week', 'pid', 'name', 'cpu_percent', 'memory_percent', 'io_read_delta', 'io_write_delta', 'threads', 'status_label']
    
    with open(metrics_file, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(header)
        
        for i in range(num_samples):
            # Pattern: 0-8 AM mostly 0 (inactive), 9-18 mostly 1 (active), 19-23 mostly 0
            hour = random.randint(0, 23)
            dow = random.randint(0, 6) # 0=Mon, 6=Sun
            
            for name in processes:
                # Simple logic for dummy data
                if 9 <= hour <= 18:
                    label = 1 if random.random() > 0.1 else 0
                else:
                    label = 0 if random.random() > 0.1 else 1
                
                cpu = random.uniform(0, 5) if label == 0 else random.uniform(5, 50)
                mem = random.uniform(0.1, 2) if label == 0 else random.uniform(2, 10)
                
                writer.writerow([
                    time.strftime('%Y-%m-%d %H:%M:%S'),
                    hour, dow,
                    random.randint(1000, 9999), 
                    name,
                    round(cpu, 2), round(mem, 2),
                    0, 0, random.randint(1, 20),
                    label
                ])
    print(f"Generated {num_samples * len(processes)} samples in {metrics_file}")

if __name__ == "__main__":
    generate_dummy_data()
