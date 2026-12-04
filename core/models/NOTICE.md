# Model files: provenance and attribution

These ONNX models are run by the verification service (hand and eye pose checks). They are committed to the
repository so that nothing is downloaded at build or run time. `SHA256SUMS` pins them; a test must check the hashes.

| File | What | Origin |
|---|---|---|
| `palm_detection.onnx` | MediaPipe palm detector | OpenCV Zoo `palm_detection_mediapipe_2023feb.onnx` (conversion of Google MediaPipe's TFLite model) |
| `hand_landmarks.onnx` | MediaPipe hand landmarks (21 points) | OpenCV Zoo `handpose_estimation_mediapipe_2023feb.onnx` |
| `face_detector.onnx` | MediaPipe BlazeFace short-range face detector | converted by us from `face_detector.tflite` inside Google's `face_landmarker.task` |
| `face_landmarks.onnx` | MediaPipe face landmarks (478 points incl. iris) | converted by us from `face_landmarks_detector.tflite` (same task file) |

Conversion of the two face models: `python -m tf2onnx.convert --tflite <file>.tflite --output <file>.onnx --opset 15`
(tensorflow-cpu 2.22, tf2onnx 1.17). Source of the task file (sha256 `64184e22...c9ff`, 2026-12-02):
`https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/latest/face_landmarker.task`.
The OpenCV Zoo files were fetched on 2026-12-02 from
`https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/` and verified against `SHA256SUMS`.

## Licences

- The MediaPipe models are copyright Google LLC, licensed under the Apache License 2.0.
- The OpenCV Zoo conversions are distributed by the OpenCV Zoo project under the Apache License 2.0
  (`LICENSE-Apache-2.0.txt` is the copy from that repository).
- The two face conversions are derivative works of the Google models under the same licence. Changes: format
  conversion from TFLite to ONNX (float16 weights stored as float32), no retraining.

Accuracy on real webcam frames has not been measured yet. See `docs/verification-service.md` in the bbn repository (not in this one).
