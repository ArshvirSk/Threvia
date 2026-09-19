import json
import os
try:
    from pymongo import MongoClient
    HAS_PYMONGO = True
except ImportError:
    HAS_PYMONGO = False

class DBClient:
    def __init__(self, use_mongo=False, mongo_uri="mongodb://localhost:27017/"):
        self.use_mongo = use_mongo and HAS_PYMONGO
        if self.use_mongo:
            try:
                self.client = MongoClient(mongo_uri, serverSelectionTimeoutMS=2000)
                self.client.server_info() # trigger exception if not running
                self.db = self.client['threvia']
                self.collection = self.db['events']
                print("Connected to MongoDB.")
            except Exception as e:
                print(f"MongoDB connection failed: {e}. Falling back to local file storage.")
                self.use_mongo = False
        
        if not self.use_mongo:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            self.local_storage_path = os.path.join(base_dir, "data", "processed", "local_db.json")
            os.makedirs(os.path.dirname(self.local_storage_path), exist_ok=True)
            self.local_events = []
            print("Using local file storage for DB.")

    def insert_event(self, event):
        if self.use_mongo:
            self.collection.insert_one(event)
            # remove _id so the dict remains purely python serializable
            event.pop('_id', None)
        else:
            self.local_events.append(event)
            
    def flush(self):
        if not self.use_mongo and self.local_events:
            with open(self.local_storage_path, 'w') as f:
                json.dump(self.local_events, f)
                
    def get_all_events(self):
        if self.use_mongo:
            return list(self.collection.find({}, {'_id': False}))
        else:
            if os.path.exists(self.local_storage_path):
                with open(self.local_storage_path, 'r') as f:
                    try:
                        return json.load(f)
                    except json.JSONDecodeError:
                        return []
            return self.local_events

if __name__ == "__main__":
    db = DBClient(use_mongo=False)
    db.insert_event({"test": "data"})
    db.flush()
    print(db.get_all_events())
