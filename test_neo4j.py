import os
from dotenv import load_dotenv
from neo4j import GraphDatabase

load_dotenv(override=True)

URI = os.getenv("NEO4J_URI")
USERNAME = os.getenv("NEO4J_USERNAME")
PASSWORD = os.getenv("NEO4J_PASSWORD")

print("Testing:", URI)

try:
    driver = GraphDatabase.driver(
        URI,
        auth=(USERNAME, PASSWORD),
        connection_timeout=30
    )

    with driver.session(database="neo4j") as session:
        result = session.run("RETURN 1 AS test")
        print("SUCCESS:", result.single()["test"])

    driver.close()

except Exception as e:
    print(type(e).__name__, str(e))