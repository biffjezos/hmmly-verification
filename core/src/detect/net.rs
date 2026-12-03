//! Thin wrappers around tract so the rest of the code never touches its types.

use tract_onnx::prelude::*;

pub type Plan = Arc<TypedRunnableModel>;

/// Parses an embedded ONNX file, pins the input to 1 x side x side x 3 float32 and optimises.
pub fn load(bytes: &[u8], side: usize) -> Result<Plan, String> {
    let mut reader = bytes;
    let mut model = tract_onnx::onnx().model_for_read(&mut reader).map_err(|e| e.to_string())?;
    model.set_input_fact(0, f32::fact([1, side, side, 3]).into()).map_err(|e| e.to_string())?;
    model.into_optimized().map_err(|e| e.to_string())?.into_runnable().map_err(|e| e.to_string())
}

/// Runs the net on one RGB image (`side*side*3` floats). Returns each output as a flat vector,
/// or `None` if anything about the run fails (the caller then treats the frame as empty).
pub fn run(plan: &Plan, side: usize, input: Vec<f32>) -> Option<Vec<Vec<f32>>> {
    let tensor = Tensor::from_shape(&[1, side, side, 3], &input).ok()?;
    let outs = plan.run(tvec!(tensor.into())).ok()?;
    let mut result = Vec::with_capacity(outs.len());
    for o in outs.iter() {
        result.push(o.to_plain_array_view::<f32>().ok()?.iter().copied().collect());
    }
    Some(result)
}
