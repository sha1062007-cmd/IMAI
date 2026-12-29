import pickle
import joblib

try:
    c_model = joblib.load(r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets\calibrated_model.pkl")
    print("calibrated_model.pkl keys:", c_model.keys())
    for k, v in c_model.items():
        print(f"Key: {k}, Type: {type(v)}")
except Exception as e:
    print("calibrated_model inspect failed:", e)

try:
    with open(r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets\zero_day_detector.pkl", "rb") as f:
        # Load custom pickle objects with mock module reference
        import sys
        import types
        
        # Define a mock module to prevent unpickling failure
        dummy_mod = types.ModuleType("zero_day_detector")
        sys.modules["zero_day_detector"] = dummy_mod
        
        # Let's inspect raw headers or unpickle with module injected
        f.seek(0)
        zd = pickle.load(f)
        print("zero_day_detector type:", type(zd))
        print("zero_day_detector attributes:", dir(zd))
except Exception as e:
    print("zero_day_detector inspect failed:", e)
