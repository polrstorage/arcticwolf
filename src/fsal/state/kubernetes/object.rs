//! A Secret as the API gave it, and the only thing that can be sent back.
//!
//! "For a PUT request, it is the client's responsibility to specify the
//! `resourceVersion` (taking this from the object being updated)"
//! (Kubernetes, "API concepts", updates), and one that names none is not
//! refused: it replaces whatever is there (measured on k3s v1.36). So an
//! [`Object`] is made of an answer that names its version, and of nothing
//! else, and its `data` is all that can be changed: there is no way to
//! write a body without the version it was made from.

use serde_json::{Map, Value};

/// A Secret, whole, at the version it was read. No `Debug`: its values
/// are nobody's to log.
#[derive(Clone)]
pub struct Object(Map<String, Value>);

impl Object {
    /// The Secret `body` holds; the error says what is wrong with it, and
    /// nothing of what it holds.
    pub fn read(body: &[u8]) -> Result<Self, String> {
        // Where it went wrong and no more: serde_json's own words may quote
        // what it read.
        let object: Map<String, Value> = serde_json::from_slice(body).map_err(|error| {
            let (line, column) = (error.line(), error.column());
            format!("no JSON object (line {line}, column {column})")
        })?;
        let version = object
            .get("metadata")
            .and_then(|metadata| metadata.get("resourceVersion"))
            .and_then(Value::as_str);
        if version.is_none_or(str::is_empty) {
            return Err("it names no resourceVersion".into());
        }
        Ok(Self(object))
    }

    /// Its keys and their values, as the API writes them (base64).
    pub fn data(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .get("data")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| Some((key.as_str(), value.as_str()?)))
    }

    /// The same Secret at the same version, everything else in it as it
    /// came (labels, annotations, owners, type), with `data` in place of
    /// its own.
    pub fn with_data(&self, data: impl IntoIterator<Item = (String, String)>) -> Self {
        let data: Map<String, Value> = data
            .into_iter()
            .map(|(key, value)| (key, Value::String(value)))
            .collect();
        let mut object = self.0.clone();
        object.insert("data".into(), Value::Object(data));
        Self(object)
    }

    /// What a PUT of it sends.
    pub fn body(&self) -> Vec<u8> {
        Value::Object(self.0.clone()).to_string().into_bytes()
    }
}
