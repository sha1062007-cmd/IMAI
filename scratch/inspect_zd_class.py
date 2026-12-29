import pickle
import sys
import types

# Create a mock module structure with ZeroDayDetector class to unpickle the object safely
zero_day_detector_module = types.ModuleType("zero_day_detector")
sys.modules["zero_day_detector"] = zero_day_detector_module

class ZeroDayDetector:
    pass

zero_day_detector_module.ZeroDayDetector = ZeroDayDetector

with open(r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets\zero_day_detector.pkl", "rb") as f:
    zd = pickle.load(f)
print("zero_day_detector loaded successfully.")
print("Type:", type(zd))
print("Dict keys / variables in zd:", zd.__dict__.keys())
for k, v in zd.__dict__.items():
    print(f"Attr: {k}, Type: {type(v)}")
