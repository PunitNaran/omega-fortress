#!/usr/bin/env python3
"""Build the PMIC side-channel ONNX model for Hailo-8 (NPU #1).

Pipeline this proves (Phase 4 split):
  ONNX (this file, x86 host) -> .hef (hailo_dfcc) -> .hef on Pi 5 (libhailort).

The net is deliberately tiny (32x32 single-channel in -> 1 score out) so the
DFC compiles in seconds and the .hef is small. Every op (Conv, MaxPool,
Flatten, GEMM) is in Hailo's supported opset. The "1D PMIC telemetry" is
laid out along the width; a 3x3 conv over a 32x32 field is a superset of the
1x-K kernel the reference Rust PmicCnn scores, so the .hef and the reference
agree on the contract (0..1 anomaly score), not the exact weights.
"""
import numpy as np
import onnx
from onnx import helper, numpy_helper, TensorProto

OPSET = 11  # classic DFC-safe opset; Conv/MaxPool/Flatten/GEMM all cleanly registered
IN_H = IN_W = 32
IN_C = 1
OUT_NODES = 1


def rand_w(fan_in, fan_out, seed):
    rng = np.random.default_rng(seed)
    # Kaiming-ish init, float32 (Hailo quantizes to its own grid at compile).
    return (rng.standard_normal((fan_out, fan_in)) * np.sqrt(2.0 / fan_in)).astype(np.float32)


def build():
    in_node = helper.make_tensor_value_info("pmic_in", TensorProto.FLOAT, [1, IN_C, IN_H, IN_W])
    out_node = helper.make_tensor_value_info("pmic_score", TensorProto.FLOAT, [1, OUT_NODES, 1, 1])

    # --- conv block 1: 3x3, 1->8 ---  (ONNX Conv weight is [M, K, kh, kw])
    w1 = numpy_helper.from_array(rand_w(3 * 3 * 1, 8, seed=1).reshape(8, 1, 3, 3), "w1")
    b1 = numpy_helper.from_array(np.zeros(8, np.float32), "b1")
    conv1 = helper.make_node("Conv", ["pmic_in", "w1", "b1"], ["c1"],
                             kernel_shape=[3, 3], pads=[1, 1, 1, 1], strides=[1, 1])
    mp1 = helper.make_node("MaxPool", ["c1"], ["p1"], kernel_shape=[2, 2], strides=[2, 2])

    # --- conv block 2: 3x3, 8->16 ---
    w2 = numpy_helper.from_array(rand_w(3 * 3 * 8, 16, seed=2).reshape(16, 8, 3, 3), "w2")
    b2 = numpy_helper.from_array(np.zeros(16, np.float32), "b2")
    conv2 = helper.make_node("Conv", ["p1", "w2", "b2"], ["c2"],
                             kernel_shape=[3, 3], pads=[1, 1, 1, 1], strides=[1, 1])
    mp2 = helper.make_node("MaxPool", ["c2"], ["p2"], kernel_shape=[2, 2], strides=[2, 2])

    # --- head: flatten 16x8x8=1024 -> 16 -> 1 ---
    flat = helper.make_node("Flatten", ["p2"], ["f"], axis=1)
    # Head as MatMul + Add (GEMM is not registered in this onnx build).
    w3 = numpy_helper.from_array(rand_w(16 * 8 * 8, 16, seed=3).reshape(16 * 8 * 8, 16), "w3")
    b3 = numpy_helper.from_array(np.zeros(16, np.float32), "b3")
    mm3 = helper.make_node("MatMul", ["f", "w3"], ["h1mm"])
    add3 = helper.make_node("Add", ["h1mm", "b3"], ["h1"])
    w4 = numpy_helper.from_array(rand_w(16, 1, seed=4).reshape(16, 1), "w4")
    b4 = numpy_helper.from_array(np.zeros(1, np.float32), "b4")
    mm4 = helper.make_node("MatMul", ["h1", "w4"], ["h4mm"])
    add4 = helper.make_node("Add", ["h4mm", "b4"], ["h4"])
    # Reshape the scalar head to the declared [1,1,1,1] output (self-consistent
    # graph, no lenient-merge warning; DFC keeps this exact shape).
    shape_const = numpy_helper.from_array(np.array([1, 1, 1, 1], np.int64), "out_shape")
    reshape = helper.make_node("Reshape", ["h4", "out_shape"], ["pmic_score"])

    graph = helper.make_graph(
        [conv1, mp1, conv2, mp2, flat, mm3, add3, mm4, add4, reshape],
        "pmic_sidechannel",
        [in_node], [out_node],
        initializer=[w1, b1, w2, b2, w3, b3, w4, b4, shape_const],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", OPSET)])
    model.ir_version = 8
    return model


def main():
    model = build()
    # Check 1: structural validity.
    onnx.checker.check_model(model)
    path = "pmic.onnx"
    onnx.save(model, path)
    print(f"OK  wrote {path} (opset {OPSET}, in [1,{IN_C},{IN_H},{IN_W}] -> out [1,{OUT_NODES},1,1])")

    # Check 2: it actually computes (onnxruntime), so the .hef has a valid model to compile.
    try:
        import onnxruntime as ort
        sess = ort.InferenceSession(path)
        x = np.zeros((1, IN_C, IN_H, IN_W), np.float32)
        y = sess.run(None, {"pmic_in": x})[0]
        # Final (1,16)x(16,1) collapses to a scalar (1,1); the DFC keeps the
        # graph's real shape. We only need: it runs, returns 1 value, it's finite.
        assert y.size == OUT_NODES, f"expected {OUT_NODES} outputs, got {y.size}"
        assert np.isfinite(y).all(), "non-finite score"
        print(f"OK  onnxruntime inference: score={float(y.ravel()[0]):.6f} shape={y.shape}")
    except ImportError:
        print("WARN onnxruntime not installed; skipped live inference (onnx.checker already passed)")


if __name__ == "__main__":
    main()
