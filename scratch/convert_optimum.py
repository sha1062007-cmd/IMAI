from optimum.exporters.onnx import main_export
import os

model_path = r"c:\Users\lenovo\Downloads\ideathon26\distilbert-20260801T032008Z-1-001\distilbert"
output_dir = r"c:\Users\lenovo\Downloads\ideathon26\optimum_distilbert"

print("Exporting DistilBERT using HuggingFace Optimum CLI...")
try:
    os.system(f'optimum-cli export onnx --model "{model_path}" "{output_dir}"')
    print("SUCCESS: Exported model to optimum_distilbert directory!")
except Exception as e:
    print("Optimum export failed:", e)
