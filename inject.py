import random
from datetime import datetime, timedelta
from pymongo import MongoClient

# ==============================
# 🔐 PASTE YOUR ATLAS URI HERE
# ==============================
MONGO_URI = "mongodb+srv://anomaly_detection:Test1234@cluster0.z2lovx1.mongodb.net/anomalyDB?retryWrites=true&w=majority"

client = MongoClient(MONGO_URI)
db = client["anomalyDB"]
collection = db["testCollection"]

TOTAL_LOGS = 10000

normal_actions = [
    "login_success",
    "read_collection",
    "write_document",
    "index_scan",
    "aggregate_small_data"
]

auth_attacks = [
    "failed_login",
    "root_login_attempt",
    "privilege_escalation_attempt"
]

sql_injections = [
    "' OR 1=1 --",
    "'; DROP TABLE users; --",
    "' UNION SELECT * FROM users --",
    "' OR 'a'='a",
    "'; shutdown --"
]

nosql_injections = [
    '{"$ne": null}',
    '{"$gt": ""}',
    '{"$where": "this.password.length < 5"}',
    '{"$regex": ".*"}'
]

slow_queries = [
    "aggregate_large_data",
    "heavy_analytics_query",
    "massive_data_export"
]

system_errors = [
    "replication_sync_failure",
    "disk_space_warning",
    "memory_spike_detected"
]

internal_ips = [f"192.168.1.{i}" for i in range(1, 100)]
external_ips = [f"{random.randint(20,200)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}" for _ in range(300)]

logs = []

print("Generating enterprise-level attack dataset...")

for i in range(TOTAL_LOGS):

    category = random.choices(
        ["normal", "auth_attack", "sql_injection", "nosql_injection",
         "slow", "system_error"],
        weights=[60, 10, 8, 7, 10, 5]
    )[0]

    timestamp = datetime.utcnow() - timedelta(
        minutes=random.randint(0, 4320)
    )

    if category == "normal":
        log = {
            "timestamp": timestamp,
            "ip": random.choice(internal_ips),
            "action": random.choice(normal_actions),
            "duration_ms": random.randint(10, 400)
        }

    elif category == "auth_attack":
        log = {
            "timestamp": timestamp,
            "ip": random.choice(external_ips),
            "action": random.choice(auth_attacks),
            "duration_ms": random.randint(20, 800)
        }

    elif category == "sql_injection":
        log = {
            "timestamp": timestamp,
            "ip": random.choice(external_ips),
            "action": "sql_injection_attempt",
            "query_payload": random.choice(sql_injections),
            "duration_ms": random.randint(10, 300)
        }

    elif category == "nosql_injection":
        log = {
            "timestamp": timestamp,
            "ip": random.choice(external_ips),
            "action": "nosql_injection_attempt",
            "query_payload": random.choice(nosql_injections),
            "duration_ms": random.randint(10, 300)
        }

    elif category == "slow":
        log = {
            "timestamp": timestamp,
            "ip": random.choice(internal_ips + external_ips),
            "action": random.choice(slow_queries),
            "duration_ms": random.randint(2000, 8000)
        }

    else:
        log = {
            "timestamp": timestamp,
            "ip": random.choice(internal_ips),
            "action": random.choice(system_errors),
            "duration_ms": random.randint(100, 500)
        }

    logs.append(log)

# ==============================
# BRUTE FORCE BURST ATTACK
# ==============================
print("Injecting brute force attack burst...")

attacker_ip = "185.220.101.5"

for i in range(100):
    logs.append({
        "timestamp": datetime.utcnow() - timedelta(minutes=5),
        "ip": attacker_ip,
        "action": "failed_login",
        "duration_ms": random.randint(10, 100)
    })

# ==============================
# DATA EXFILTRATION EVENT
# ==============================
logs.append({
    "timestamp": datetime.utcnow(),
    "ip": "192.168.1.10",
    "action": "massive_data_export",
    "duration_ms": 9500
})

# ==============================
# BULK INSERT
# ==============================
print("Inserting logs into MongoDB Atlas...")
collection.insert_many(logs)

print(f"Inserted {len(logs)} enterprise logs successfully.")