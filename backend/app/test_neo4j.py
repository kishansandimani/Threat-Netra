import os
from dotenv import load_dotenv
from neo4j import GraphDatabase

load_dotenv()

URI = os.getenv("NEO4J_URI")
USERNAME = os.getenv("NEO4J_USERNAME")
PASSWORD = os.getenv("NEO4J_PASSWORD")

try:
    driver = GraphDatabase.driver(
        URI,
        auth=(USERNAME, PASSWORD)
    )

    driver.verify_connectivity()

    print("✅ Neo4j AuraDB Connected Successfully!")

    with driver.session() as session:
        result = session.run("RETURN 'Neo4j is working!' AS message")
        print(result.single()["message"])

    driver.close()

except Exception as e:
    print("❌ Connection Failed:", e)