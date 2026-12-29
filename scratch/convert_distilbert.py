import torch
from transformers import DistilBertForSequenceClassification, DistilBertTokenizer
import os

model_path = r"c:\Users\lenovo\Downloads\ideathon26\distilbert-20260801T032008Z-1-001\distilbert"
output_onnx_path = r"c:\Users\lenovo\Downloads\ideathon26\distilbert_spam.onnx"

print("Loading model and tokenizer...")
tokenizer = DistilBertTokenizer.from_pretrained(model_path)
model = DistilBertForSequenceClassification.from_pretrained(model_path)
model.eval()

# Sample input text for tracing
dummy_text = "Free entry in a weekly competition to win cash prizes! Reply or click link now"
inputs = tokenizer(dummy_text, return_tensors="pt", padding=True, truncation=True, max_length=60)

input_ids = inputs["input_ids"]
attention_mask = inputs["attention_mask"]

print("Exporting model to ONNX...")
torch.onnx.export(
    model,
    (input_ids, attention_mask),
    output_onnx_path,
    input_names=["input_ids", "attention_mask"],
    output_names=["logits"],
    dynamic_axes={
        "input_ids": {0: "batch_size", 1: "sequence_length"},
        "attention_mask": {0: "batch_size", 1: "sequence_length"},
        "logits": {0: "batch_size"}
    },
    opset_version=12
)

print(f"SUCCESS: Exported DistilBERT to {output_onnx_path}!")
