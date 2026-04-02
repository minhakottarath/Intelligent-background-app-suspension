import time
import sys
import os
import math

def main():
    pid = os.getpid()
    print(f"==== Dummy Workload Started (PID: {pid}) ====")
    print("This script will consume CPU cycles and print to the console.")
    print("When suspended, the counter and CPU usage will completely stop.")
    
    counter = 0
    try:
        while True:
            # Simulate CPU work
            for _ in range(5000):
                math.sqrt(12345.6789)
                
            counter += 1
            print(f"[{pid}] Working... Iteration: {counter}. Waiting for SIGSTOP.", flush=True)
            time.sleep(0.5) # Slight sleep to keep console legible
            
    except KeyboardInterrupt:
        print("\n==== Workload Terminated ====")

if __name__ == "__main__":
    main()
