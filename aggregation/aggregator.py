import mysql.connector
import time
import os

if os.environ["DB_HOST"] not in ("localhost", "127.0.0.1", "::1") and not os.getenv("DB_SSL_CA"):
    raise ValueError("Remote database requires DB_SSL_CA")

db = mysql.connector.connect(
    host=os.environ["DB_HOST"],
    user=os.environ["DB_USER"],
    password=os.environ["DB_PASSWORD"],
    database=os.environ["DB_NAME"],
    **({"ssl_ca": os.environ["DB_SSL_CA"], "ssl_verify_cert": True,
        "ssl_verify_identity": True} if os.getenv("DB_SSL_CA") else {})
)

cursor = db.cursor()

print("Aggregator started...")

while True:

    query = """
    SELECT 
        src_ip,
        COUNT(*) as packet_count,
        SUM(length) as total_bytes,
        COUNT(DISTINCT dst_port) as unique_ports
    FROM packets
    WHERE timestamp >= NOW() - INTERVAL 1 MINUTE
    GROUP BY src_ip
    """

    cursor.execute(query)
    results = cursor.fetchall()

    insert_query = """
    INSERT INTO traffic_summary(src_ip, packet_count, total_bytes, unique_ports)
    VALUES (%s, %s, %s, %s)
    """

    for row in results:
        cursor.execute(insert_query, row)

    db.commit()

    print("Inserted aggregated data")

    time.sleep(30)
