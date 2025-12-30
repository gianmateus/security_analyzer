import re
from collections import Counter

# 1. Configuration
LOG_FILE = "access.log"
FAILED_LOGIN_THRESHOLD = 3 # Failed login attempts before alert

def analyze_logs():
    ip_list = []
    failed_attempts = Counter()

    # 2. Reading the file line by line
    with open(LOG_FILE, "r") as file:
        for line in file:
            # Using regex to extract IP address 
            ip_match = re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', line)

            if ip_match:
                ip = ip_match.group()
                ip_list.append(ip)

                # Checking if the error code is 401 (Login failed)
                if "401" in line:
                    failed_attempts[ip] += 1

    # 3. Printing results
    print("--- LOG ANALYSIS ---")
    counts = Counter(ip_list)
    for ip, count in counts.items():
        print(f"IP: {ip} | Attempts: {count}")

    print("\n--- SECURITY ALERTS ---")
    for ip, count in failed_attempts.items():
        if count >= FAILED_LOGIN_THRESHOLD:
            print(f"ALERT: IP {ip} has failed to login {count} times.")

if __name__ == "__main__":
    analyze_logs()

    
    