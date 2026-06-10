from pymongo import MongoClient
from config import MONGO_URI

client = MongoClient(MONGO_URI)

db          = client["sentinelq"]
events      = db["events"]
alerts      = db["alerts"]
predictions = db["predictions"]

def get_db():
    return db