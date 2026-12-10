import yaml
import csv
import time
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler

# Load configuration
with open("desired_state.yaml", "r") as f:
    policy = yaml.safe_load(f)

with open("inventory.yaml", "r") as f:
    inventory = yaml.safe_load(f)

XYZ = policy["npm_xyz"]
SYSLOG_SERVER = policy["syslog_server"]
POLL_INTERVAL = policy["guardian"]["poll_interval"]

CSV_FILE = f"monitoring_log_{XYZ}.csv"

# Collect devices from inventory
devices = []

for group_name, group_data in inventory["all"]["children"].items():
    for name, data in group_data["hosts"].items():
        devices.append({
            "name": name,
            "role": group_name,
            "ip": data["ansible_host"],
            "username": inventory["all"]["vars"]["ansible_user"],
            "password": inventory["all"]["vars"]["ansible_password"],
            "device_type": "cisco_ios"
        })


def check_hostname(prompt, name):
    expected = f"{name}-{XYZ}"
    actual = prompt.rstrip("#>").strip()

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": actual,
        "status": status
    }


def check_syslog(output):
    expected = f"logging host {SYSLOG_SERVER}"

    found = any(
        line.strip() == expected
        for line in output.splitlines()
    )

    actual = expected if found else "missing"

    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": actual,
        "status": "COMPLIANT" if found else "DRIFT"
    }


def check_loopback(conn):
    config = conn.send_command(
        f"show running-config interface {policy['router_policy']['loopback']['name']}"
    )

    interface = policy["router_policy"]["loopback"]

    expected_ip = interface["ip"]
    expected_mask = interface["mask"]
    expected_description = interface["description"]

    ip_ok = re.search(
        rf"ip address {re.escape(expected_ip)} {re.escape(expected_mask)}",
        config
    ) is not None

    description_ok = (
        f"description {expected_description}" in config
    )

    brief = conn.send_command("show ip interface brief")
    loopback_name = interface["name"]

    line = next(

        (x for x in brief.splitlines() if x.split() and x.split()[0] == loopback_name),
        ""
    )

    up = bool(re.search(r"\bup\s+up\b", line))

    compliant = ip_ok and description_ok and up

    if not line:
        actual = "missing"
    elif not up:
        actual = "shutdown or down"
    elif not ip_ok:
        actual = "wrong IP address"
    elif not description_ok:
        actual = "wrong description"

    else:

        actual = "up, IP and description correct"

    return {
        "code": "GS-03",
        "item": loopback_name,
        "expected": f"up, {expected_ip}, {expected_description}",
        "actual": actual,
        "status": "COMPLIANT" if compliant else "DRIFT"
    }


def check_vlan(output):
    vlan = policy["switch_policy"]["critical_vlan"]

    expected_id = str(vlan["id"])
    expected_name = vlan["name"]

    found = False
    actual = "missing"

    for line in output.splitlines():
        parts = line.split()

        if len(parts) >= 2 and parts[0] == expected_id:
            actual = parts[1]
            found = True
            break

    compliant = found and actual == expected_name

    if found and actual != expected_name:
        actual = f"renamed to {actual}"

    return {
        "code": "GS-04",
        "item": f"VLAN {expected_id}",
        "expected": expected_name,
        "actual": actual,
        "status": "COMPLIANT" if compliant else "DRIFT"
    }


def poll_device(device):
    results = []
    conn = None

    try:
        conn = ConnectHandler(
            device_type=device["device_type"],
            host=device["ip"],
            username=device["username"],
            password=device["password"],
            secret=device["password"],
            timeout=10,
            conn_timeout=10,
            global_delay_factor=2
        )

        conn.enable()
        prompt = conn.find_prompt()
        prompt = prompt.replace("#","").replace(">","").strip()
        name = device["name"]

        results.append(
            check_hostname(prompt, name)
        )

        syslog_output = conn.send_command(
            "show running-config | include ^logging host"
        )

        results.append(
            check_syslog(syslog_output)
        )

        if device["role"] == "routers":
            results.append(check_loopback(conn))

        elif device["role"] == "switches":
            vlan_output = conn.send_command("show vlan brief")
            results.append(check_vlan(vlan_output))

    except Exception as error:
        return [{
            "code": "CONNECTION",
            "item": "SSH",
            "expected": "reachable",
            "actual": f"UNREACHABLE: {error}",
            "status": "UNREACHABLE"
        }]

    finally:
        if conn:
            conn.disconnect()

    return results


def poll_all():
    start = time.time()
    all_results = []

    with ThreadPoolExecutor(max_workers=len(devices)) as executor:
        futures = {
            executor.submit(poll_device, device): device
            for device in devices
        }

        for future in as_completed(futures):
            device = futures[future]

            try:
                results = future.result()
            except Exception as error:
                results = [{
                    "code": "CONNECTION",
                    "item": "SSH",
                    "expected": "reachable",
                    "actual": str(error),
                    "status": "UNREACHABLE"
                }]
            for result in results:
                all_results.append({
                    "device": device["name"],
                    **result
                })

    elapsed = time.time() - start

    return all_results, elapsed

def write_csv(results, cycle):
    file_exists = False

    try:
        with open(CSV_FILE, "r"):
            file_exists = True
    except FileNotFoundError:
        pass

    with open(CSV_FILE, "a", newline="") as f:
        fields = [
            "timestamp", "cycle", "device", "code",
            "item", "expected", "actual", "status", "action"
        ]

        writer = csv.DictWriter(f, fieldnames=fields)

        if not file_exists:
            writer.writeheader()

        for result in results:
            writer.writerow({
                "timestamp": datetime.now().isoformat(),
                "cycle": cycle,
                "device": result["device"],
                "code": result["code"],
                "item": result["item"],
                "expected": result["expected"],
                "actual": result["actual"],
                "status": result["status"],
                "action": "NONE"
            })


def main():
    cycle = 0

    print(f"[GUARDIAN-{XYZ}] Monitoring devices every {POLL_INTERVAL}s")

    while True:
        cycle += 1

        print(f"\n[{datetime.now()}] === cycle {cycle} ===")

        results, elapsed = poll_all()

        for result in sorted(results, key=lambda x: x["device"]):
            status = result["status"]

            if status == "COMPLIANT":
                label = "OK"
            elif status == "DRIFT":
                label = "DRIFT"
            else:
                label = "UNREACHABLE"

            print(
                f"[{label}] {result['device']} "
                f"{result['code']} {result['item']} "
                f"| expected: {result['expected']} "
                f"| actual: {result['actual']}"
            )

        write_csv(results, cycle)

        print(
            f"\nPolled {len(devices)} devices in {elapsed:.2f}s"
        )

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
