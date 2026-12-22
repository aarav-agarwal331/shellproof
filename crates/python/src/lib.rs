use pyo3::prelude::*;

#[pyfunction]
fn check_json(py: Python<'_>, command: &str) -> String {
    let command = command.to_owned();
    py.detach(|| shellproof::check(&command).to_json())
}

#[pymodule(gil_used = false)]
fn _shellproof(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(check_json, m)?)
}
