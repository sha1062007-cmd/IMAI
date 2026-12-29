import pickle
import joblib
import sys
import os

files = [
    r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets\calibrated_model.pkl",
    r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets\phishing_detector.pkl",
    r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets\zero_day_detector.pkl"
]

print("--- DIAGNOSTIC SCRIPT START ---")
print("Python version:", sys.version)

try:
    import sklearn
    print("scikit-learn version installed:", sklearn.__version__)
except ImportError:
    print("scikit-learn is NOT installed!")

try:
    import skl2onnx
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType
    print("skl2onnx version installed:", skl2onnx.__version__)
except ImportError:
    print("skl2onnx is NOT installed!")

for f_path in files:
    print(f"\n==========================================")
    print(f"ANALYZING: {os.path.basename(f_path)}")
    print(f"==========================================")
    
    if not os.path.exists(f_path):
        print("ERROR: File does not exist at path:", f_path)
        continue
        
    model = None
    try:
        model = joblib.load(f_path)
        print("Loaded successfully with joblib.")
    except Exception as e:
        print("joblib load failed, trying pickle:")
        try:
            with open(f_path, "rb") as f:
                model = pickle.load(f)
            print("Loaded successfully with pickle.")
        except Exception as e2:
            print("pickle load failed as well:", e2)
            continue
            
    print("Type:", type(model))
    print("Module:", model.__class__.__module__)
    
    # 1. Pipeline check
    if hasattr(model, "steps"):
        print("Pipeline Steps:")
        for name, step in model.steps:
            print(f"  - {name}: {type(step)}")
            
    # 2. Features count
    if hasattr(model, "n_features_in_"):
        print("n_features_in_:", model.n_features_in_)
    elif hasattr(model, "feature_names_in_"):
        print("feature_names_in_:", model.feature_names_in_)
    else:
        print("n_features_in_ or feature_names_in_ is NOT present.")
        
    # Try to print params
    try:
        params = model.get_params(deep=False)
        print("Top-level parameters:", params)
    except Exception as e:
        print("get_params failed:", e)
        
    # Try ONNX conversion
    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        
        n_features = 14 # default fallback
        if hasattr(model, "n_features_in_"):
            n_features = model.n_features_in_
            
        initial_type = [('float_input', FloatTensorType([None, n_features]))]
        print(f"Attempting skl2onnx conversion with FloatTensorType shape [None, {n_features}]...")
        onx = convert_sklearn(model, initial_types=initial_type)
        print("CONVERSION SUCCESSFUL!")
    except Exception as e:
        print("CONVERSION FAILED! Traceback:")
        import traceback
        traceback.print_exc()

print("\n--- DIAGNOSTIC SCRIPT END ---")
