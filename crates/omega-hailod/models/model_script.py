# Hailo DFC model script for pmic.onnx (Hailo-8)
# ponytail: quantize every weight-bearing layer int8; DFC auto-calibrates ranges.
quantization_param(["conv1", "conv2", "fc1", "fc2"])
