use super::provenance::RenderedBlock;
use crate::FsError;
use serde_json::Value;

/// What a run that succeeded answers.
#[derive(Debug, Default, PartialEq)]
pub struct Done {
    /// The text the model reads.
    pub text: String,
    /// More text parts, each after `text`, in order: how a command ended, say.
    pub notes: Vec<String>,
    /// A unified diff per file the run changed.
    pub diffs: Vec<String>,
    /// Whether more was there than the answer shows.
    pub truncated: bool,
    /// The answer as a value a program reads, for a tool that gives one.
    pub structured: Option<Value>,
    /// A file shown as itself, an image or a PDF, for the model to see rather than read as text.
    pub media: Option<Media>,
    /// The policy id the run's command ran under, as its terminal's create attested it; `None` when the command
    /// ran unsandboxed or the run started none.
    pub sandbox: Option<String>,
    /// URI of untrusted external content; when `Some`, every emitted `Part` is stamped `source.untrusted = true`.
    pub untrusted_source_uri: Option<String>,
    /// `text` as the blocks it was rendered in, each with every file it names; empty for a run that keeps none.
    pub blocks: Vec<RenderedBlock>,
}

/// A file's bytes as a media part: an image or a PDF.
#[derive(Debug, Default, PartialEq)]
pub struct Media {
    /// Its media type, such as `image/png` or `application/pdf`.
    pub media_type: String,
    /// The bytes.
    pub data: Vec<u8>,
}

impl Done {
    /// An answer of `text` alone.
    pub fn text(text: impl Into<String>) -> Done {
        Done {
            text: text.into(),
            ..Done::default()
        }
    }
}

/// Why a run failed.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// The tool refused the call; the model reads why, and nothing changed.
    Refused(String),
    /// A Host call failed: the kernel refused an effect, or the call was cancelled.
    Host(FsError),
    /// A multi-file mutation failed mid-commit and rollback could not verify the original state.
    OutcomeUnknown(String),
}

impl From<FsError> for Failure {
    fn from(error: FsError) -> Failure {
        Failure::Host(error)
    }
}

/// What a run answers.
pub type Outcome = Result<Done, Failure>;

/// A refusal of `message`.
pub fn refuse<T>(message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Refused(message.into()))
}

/// A call's arguments, the JSON text the model wrote, as a value; whole numbers are made integers again.
pub fn arguments(text: &str) -> Result<Value, FsError> {
    let mut value: Value = if text.trim().is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_str(text).map_err(|e| {
            FsError::invalid_argument("arguments", format!("the arguments are not JSON: {e}"))
        })?
    };
    if !value.is_object() {
        return Err(FsError::invalid_argument(
            "arguments",
            "the arguments are not a JSON object",
        ));
    }
    whole_numbers_as_integers(&mut value);
    Ok(value)
}

/// The refusal of a path the scope can't name, as `Tools/ScopeOf` answers it.
pub fn unscoped(field: &str, message: String) -> FsError {
    FsError::invalid_argument(field, message)
}

// JSON clients may send whole-valued doubles for integer fields. Convert
// only exact integers below 2^53, where doubles still distinguish neighbors.
fn whole_numbers_as_integers(value: &mut Value) {
    match value {
        Value::Number(number) if number.is_f64() => {
            if let Some(n) = number.as_f64()
                && n.fract() == 0.0
                && n.abs() < (1_u64 << 53) as f64
            {
                *number = (n as i64).into();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(whole_numbers_as_integers),
        Value::Object(fields) => fields.values_mut().for_each(whole_numbers_as_integers),
        _ => {}
    }
}
