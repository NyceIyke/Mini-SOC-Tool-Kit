import socket
import hashlib
import time
import re
import requests
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

# -------------------------
# DASHBOARD
# -------------------------

def dashboard():

    print("\n==============================")
    print("   MINI SOC SECURITY TOOLKIT")
    print("==============================")
    print("1. Fast Port Scanner")
    print("2. Password Strength Checker")
    print("3. Real-Time Log Monitor")
    print("4. File Integrity Monitor")
    print("5. Exit\n")


# -------------------------
# MULTITHREADED PORT SCANNER
# -------------------------

def scan_port(target, port):

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket.setdefaulttimeout(1)

        result = sock.connect_ex((target, port))

        if result == 0:
            print(f"[OPEN] Port {port}")

        sock.close()

    except:
        pass


def fast_port_scanner():

    target = input("Target IP: ")

    print(f"\nScanning {target} (ports 1-1024)\n")

    with ThreadPoolExecutor(max_workers=100) as executor:
        for port in range(1, 1025):
            executor.submit(scan_port, target, port)


# -------------------------
# PASSWORD CHECKER
# -------------------------

def password_checker():

    password = input("Enter password: ")
    score = 0

    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"[a-z]", password):
        score += 1
    if re.search(r"[0-9]", password):
        score += 1
    if re.search(r"[!@#$%^&*()]", password):
        score += 1

    print(f"\nPassword Score: {score}/6")

    if score <= 2:
        print("Weak Password")
    elif score <= 4:
        print("Moderate Password")
    else:
        print("Strong Password")


# -------------------------
# IP GEOLOCATION
# -------------------------

def geolocate_ip(ip):

    try:

        response = requests.get(f"http://ip-api.com/json/{ip}")
        data = response.json()

        country = data.get("country")
        city = data.get("city")

        print(f"Location: {city}, {country}")

    except:
        print("Geolocation lookup failed")


# -------------------------
# REAL TIME LOG MONITOR
# -------------------------

def log_monitor():

    log_file = "auth.log"

    print("\nMonitoring log file...\n")

    failed_attempts = defaultdict(int)

    with open(log_file, "r") as file:
        file.seek(0, 2)

        while True:

            line = file.readline()

            if not line:
                time.sleep(1)
                continue

            if "Failed password" in line:

                ip_match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)

                if ip_match:

                    ip = ip_match.group(1)

                    failed_attempts[ip] += 1

                    print(f"Failed login from {ip}")

                    if failed_attempts[ip] >= 3:

                        print("\n⚠ POSSIBLE BRUTE FORCE ATTACK")
                        print(f"Attacker IP: {ip}")

                        geolocate_ip(ip)

                        print()


# -------------------------
# FILE INTEGRITY MONITOR
# -------------------------

def file_monitor():

    file_path = input("File to monitor: ")

    def get_hash(file):

        sha256 = hashlib.sha256()

        with open(file, "rb") as f:
            while chunk := f.read(4096):
                sha256.update(chunk)

        return sha256.hexdigest()

    baseline = get_hash(file_path)

    print("\nMonitoring file integrity...\n")

    try:

        while True:

            time.sleep(5)

            current = get_hash(file_path)

            if baseline != current:

                print("⚠ ALERT: File modified!")

                baseline = current

    except KeyboardInterrupt:
        print("Monitoring stopped")


# -------------------------
# MAIN PROGRAM
# -------------------------

def main():

    while True:

        dashboard()

        choice = input("Select option: ")

        if choice == "1":
            fast_port_scanner()

        elif choice == "2":
            password_checker()

        elif choice == "3":
            log_monitor()

        elif choice == "4":
            file_monitor()

        elif choice == "5":
            break

        else:
            print("Invalid option")


if __name__ == "__main__":
    main()