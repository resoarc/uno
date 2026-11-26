//! UNØ runtime values and their canonical formatting/kind mapping.
use super::{TaskRecord, RecordSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value { Int(i64), Bool(bool), Text(String), List(Vec<String>), Tasks(Vec<TaskRecord>), Records(RecordSet), ReadonlyRecords(RecordSet) }
impl Value {
    pub(super) fn printed(&self) -> String {
        match self {
            Self::Int(x) => x.to_string(),
            Self::Bool(x) => x.to_string(),
            Self::Text(x) => x.clone(),
            Self::List(_) => "[list]".to_string(),
            Self::Tasks(_) => "[tasks]".to_string(),
            Self::Records(_) => "[records]".to_string(),
            Self::ReadonlyRecords(_) => "[readonly-records]".to_string(),
        }
    }
    pub(super) fn kind(&self) -> &'static str {
        match self { Self::Int(_) => "integer", Self::Bool(_) => "boolean", Self::Text(_) => "text", Self::List(_) => "list", Self::Tasks(_) => "tasks", Self::Records(_) => "records",Self::ReadonlyRecords(_) => "readonly-records" }
    }
}
